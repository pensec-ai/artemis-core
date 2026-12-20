//! Persistence for the agent: sessions, messages, a hash-chained
//! action audit, and the notes pinboard. Backed by the v6 tables in
//! `schema.rs`.
//!
//! The action chain is tamper-evident: each row's `this_hash` is
//! `keyed_hash(prev_hash || canonical_record)`, and `prev_hash` is the
//! previous row's `this_hash` (the first row chains off the session's seed
//! tip). [`AgentStore::verify_chain`] walks a session, confirms the links, and
//! anchors the last link against the session's independently-stored tip so a
//! silent tail-truncation (deleting the last N rows) is caught too.
//!
//! The hash is KEYED with a per-install 32-byte secret kept in a 0600 file in
//! the data dir, SEPARATE from the SQLite database (see
//! [`AgentStore::with_audit_key`]). This is DEFENSE-IN-DEPTH, not cryptographic
//! non-repudiation: it raises forgery from "any DB write" to "DB write + read
//! of the separate key file". An attacker with both can still recompute a
//! valid chain.

use std::path::{Path, PathBuf};

use anyhow::Result;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, OptionalExtension};

/// A persisted session header.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentSessionRow {
    pub id: String,
    pub created_at: String,
    pub model: String,
    pub provider: String,
    pub title: Option<String>,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_usd: f64,
    pub tip_hash: String,
    /// id of the configured `llm_providers` row driving this session. `None`
    /// for legacy rows (fall back to the `provider` column).
    pub provider_id: Option<String>,
    /// Optional human-readable session label for the picker.
    pub label: Option<String>,
    /// Per-session system-prompt override. `None` = use the default prompt.
    pub system_prompt_override: Option<String>,
    /// id of the governing `engagements` row. `None` = legacy / unassigned
    /// session, resolved to the seeded `ad-hoc` default at runtime.
    pub engagement_id: Option<String>,
    /// The session's own airgap toggle; the engagement's can only add to it.
    pub airgap: bool,
    /// Output-token cap. `None` = unlimited.
    pub max_output: Option<u32>,
    /// Estimated-cost cap in USD. `None` = unlimited.
    pub max_cost_usd: Option<f64>,
}

const SESSION_COLUMNS: &str = "id, created_at, model, provider, title, tokens_in, tokens_out, \
     cost_usd, tip_hash, provider_id, label, system_prompt_override, engagement_id, airgap, \
     max_output, max_cost_usd";

/// Map a row selected with [`SESSION_COLUMNS`].
fn session_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AgentSessionRow> {
    Ok(AgentSessionRow {
        id: r.get(0)?,
        created_at: r.get(1)?,
        model: r.get(2)?,
        provider: r.get(3)?,
        title: r.get(4)?,
        tokens_in: r.get(5)?,
        tokens_out: r.get(6)?,
        cost_usd: r.get(7)?,
        tip_hash: r.get(8)?,
        provider_id: r.get(9)?,
        label: r.get(10)?,
        system_prompt_override: r.get(11)?,
        engagement_id: r.get(12)?,
        airgap: r.get(13)?,
        max_output: r.get(14)?,
        max_cost_usd: r.get(15)?,
    })
}

/// A persisted, NON-SECRET provider configuration. The API key is never
/// stored on this row (or anywhere in SQLite) — it lives only in the
/// IPC-layer `AgentManager`'s in-memory key map.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LlmProviderRow {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub base_url: Option<String>,
    pub default_model: String,
    /// JSON-encoded `CompatFlags`.
    pub flags: String,
    pub created_at: String,
}

/// One row of a session's hash-chained tool-action audit, surfaced read-only
/// to the UI by [`AgentStore::list_actions`], in chain order (`seq`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditActionRow {
    pub seq: i64,
    pub tool: String,
    pub args_digest: String,
    pub outcome: String,
    pub prev_hash: String,
    pub this_hash: String,
    pub created_at: String,
}

/// Result of walking a session's action chain. `ok` is false when any link
/// fails to verify, when the chain was tail-truncated, or when the chain is
/// keyed but the key file is missing (unverifiable).
///
/// * `broken_seq` — the `seq` of the first row whose `prev_hash` link or
///   recomputed `this_hash` did not match. On a tail-truncation it is the
///   expected-next `seq` (the first row that is now missing).
/// * `truncated` — true when the per-link walk passed but the last row's
///   `this_hash` does not equal the session's independently-stored `tip_hash`
///   (rows were deleted off the end after the tip was recorded).
/// * `unverifiable` — true when the chain is keyed but the key file is absent,
///   or when rows older than the key do not match it, as in a workspace
///   imported from another install. Reported instead of a silent pass.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct AuditVerify {
    pub ok: bool,
    pub broken_seq: Option<i64>,
    pub truncated: bool,
    pub unverifiable: bool,
}

/// An authorization "engagement" — the governance envelope a session may be
/// bound to. Sessions without one fall back to the seeded `ad-hoc` default. The
/// `auth_doc_hash` is the blake3 digest of `auth_doc_text`, letting the UI
/// prove the stored authorization document hasn't changed.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Engagement {
    pub id: String,
    pub name: String,
    pub auth_doc_hash: Option<String>,
    pub auth_doc_text: Option<String>,
    pub airgap: bool,
    pub created_at: String,
    pub confirmed_at: Option<String>,
    pub reconfirmed_at: Option<String>,
}

/// A persisted message.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentMessageRow {
    pub id: String,
    pub seq: i64,
    pub role: String,
    /// JSON array of ContentBlock (opaque to this layer).
    pub content: String,
    pub created_at: String,
}

/// A persisted memory note.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentNoteRow {
    pub id: String,
    pub key: Option<String>,
    pub note: String,
    pub created_at: String,
}

/// A typed working-memory row. Distinct from [`AgentNoteRow`], the v6 freeform
/// pinboard: these rows carry a `kind` (`fact` | `hypothesis` | `plan` |
/// `note`) and `content`, written via [`AgentStore::memory_add`] and read via
/// [`AgentStore::memory_query`] / [`AgentStore::memory_recall`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct MemoryRow {
    pub id: String,
    /// The session (or stable per-run key) this note belongs to.
    pub session_id: Option<String>,
    /// `fact` | `hypothesis` | `plan` | `note` — free text, but these four are
    /// the intended taxonomy.
    pub kind: String,
    pub content: String,
    pub created_at: String,
}

#[derive(Clone)]
pub struct AgentStore {
    pool: Pool<SqliteConnectionManager>,
    /// Per-install keyed-hash secret for the action audit chain. `None` =
    /// keyless mode (legacy / tests): the chain still hash-chains and is
    /// tamper-evident, but is forgeable by anyone with DB write. When `Some`,
    /// the chain uses blake3 keyed_hash so a DB-only attacker cannot forge it.
    audit_key: Option<[u8; 32]>,
    /// Path to the 0600 key file when keying is configured. Checked at verify
    /// time: if the file has gone missing we report `unverifiable` rather than
    /// silently passing/failing a chain we can no longer authenticate.
    audit_key_path: Option<PathBuf>,
}

const ZERO_TIP: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// File name of the per-install audit-chain key. Lives in the data dir,
/// SEPARATE from `project.sqlite`, so a DB-only compromise cannot read it.
const AUDIT_KEY_FILE: &str = "agent-audit.key";

/// Stable id of the seeded default engagement (the v16 migration inserts it).
/// A session with `engagement_id = NULL` resolves to this row at runtime.
pub const DEFAULT_ENGAGEMENT_ID: &str = "ad-hoc";

impl AgentStore {
    /// Construct WITHOUT an audit key (legacy / tests). The action chain uses
    /// a plain, keyless blake3 hash: tamper-evident but forgeable by anyone
    /// with DB write. Production call sites should prefer
    /// [`AgentStore::with_audit_key`] so the chain is keyed.
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        AgentStore {
            pool,
            audit_key: None,
            audit_key_path: None,
        }
    }

    /// Wrap an existing `Arc`'d pool (the one `HistoryStore` already holds).
    /// Keyless, like [`AgentStore::new`]; use [`AgentStore::with_audit_key`]
    /// when the resulting store will write/verify the audit chain.
    pub fn from_pool(pool: Pool<SqliteConnectionManager>) -> Self {
        AgentStore {
            pool,
            audit_key: None,
            audit_key_path: None,
        }
    }

    /// Construct with the per-install audit key loaded (or generated on first
    /// use) from a 0600 file in `data_dir`. Preferred for production: the keyed
    /// blake3 hash means a DB-only attacker — who cannot read the separate key
    /// file — cannot forge a valid chain.
    ///
    /// This is DEFENSE-IN-DEPTH, NOT cryptographic non-repudiation: an attacker
    /// holding BOTH DB write AND key-file read can still recompute a valid
    /// chain. The key simply raises the bar from "any DB write" to "DB write +
    /// key-file read", keeping forgery out of trivially-DB-only reach.
    ///
    /// Keying applies to chains WRITTEN under a keyed store. A pre-existing
    /// keyless chain (created before the key was introduced) will not verify
    /// under a keyed store — the keyed chain is effectively a new-install
    /// feature; existing installs' prior keyless rows are not migrated.
    pub fn with_audit_key(pool: Pool<SqliteConnectionManager>, data_dir: &Path) -> Result<Self> {
        let key = load_or_create_audit_key(data_dir)?;
        Ok(AgentStore {
            pool,
            audit_key: Some(key),
            audit_key_path: Some(data_dir.join(AUDIT_KEY_FILE)),
        })
    }

    // --- sessions --------------------------------------------------------

    pub fn create_session(
        &self,
        id: &str,
        model: &str,
        provider: &str,
        system_prompt: &str,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT INTO agent_sessions
             (id, created_at, model, provider, system_prompt, tip_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, now(), model, provider, system_prompt, ZERO_TIP],
        )?;
        Ok(())
    }

    pub fn list_sessions(&self, limit: u32) -> Result<Vec<AgentSessionRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {SESSION_COLUMNS} FROM agent_sessions ORDER BY created_at DESC LIMIT ?1",
        ))?;
        let rows = stmt.query_map(params![limit], session_row)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// List sessions governed by one engagement ("project"), newest-first.
    ///
    /// A session belongs to the engagement when its `engagement_id` equals
    /// `engagement_id`. As a special case, when the arg is the seeded
    /// [`DEFAULT_ENGAGEMENT_ID`] ("ad-hoc"), legacy sessions with a NULL
    /// `engagement_id` are ALSO included — they resolve to the ad-hoc default
    /// at runtime, so they should show under it in the picker.
    pub fn list_sessions_for_engagement(
        &self,
        engagement_id: &str,
        limit: u32,
    ) -> Result<Vec<AgentSessionRow>> {
        let conn = self.pool.get()?;
        let include_null = engagement_id == DEFAULT_ENGAGEMENT_ID;
        let mut stmt = conn.prepare(&format!(
            "SELECT {SESSION_COLUMNS} FROM agent_sessions
             WHERE engagement_id = ?1 OR (?2 AND engagement_id IS NULL)
             ORDER BY created_at DESC LIMIT ?3",
        ))?;
        let rows = stmt.query_map(params![engagement_id, include_null, limit], session_row)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_session(&self, id: &str) -> Result<Option<AgentSessionRow>> {
        let conn = self.pool.get()?;
        Ok(conn
            .query_row(
                &format!("SELECT {SESSION_COLUMNS} FROM agent_sessions WHERE id = ?1"),
                params![id],
                session_row,
            )
            .optional()?)
    }

    /// Set the session's own airgap toggle.
    pub fn set_session_airgap(&self, id: &str, on: bool) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions SET airgap = ?2 WHERE id = ?1",
            params![id, on],
        )?;
        Ok(())
    }

    /// Set the session's budget caps; `None` leaves a cap as it is.
    pub fn set_session_caps(
        &self,
        id: &str,
        max_output: Option<u32>,
        max_cost_usd: Option<f64>,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions
             SET max_output = COALESCE(?2, max_output), max_cost_usd = COALESCE(?3, max_cost_usd)
             WHERE id = ?1",
            params![id, max_output, max_cost_usd],
        )?;
        Ok(())
    }

    pub fn set_title(&self, id: &str, title: &str) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions SET title = ?2 WHERE id = ?1 AND title IS NULL",
            params![id, title],
        )?;
        Ok(())
    }

    pub fn add_usage(
        &self,
        id: &str,
        tokens_in: u32,
        tokens_out: u32,
        cost_usd: f64,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions
             SET tokens_in = tokens_in + ?2, tokens_out = tokens_out + ?3, cost_usd = cost_usd + ?4
             WHERE id = ?1",
            params![id, tokens_in as i64, tokens_out as i64, cost_usd],
        )?;
        Ok(())
    }

    /// Set (or clear) the configured provider id for a session.
    pub fn set_session_provider(&self, id: &str, provider_id: Option<&str>) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions SET provider_id = ?2 WHERE id = ?1",
            params![id, provider_id],
        )?;
        Ok(())
    }

    /// Set (or clear) the human-readable label for a session.
    pub fn set_session_label(&self, id: &str, label: Option<&str>) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions SET label = ?2 WHERE id = ?1",
            params![id, label],
        )?;
        Ok(())
    }

    /// Update the active model (and optionally repoint the provider) for a
    /// session. `provider_id = None` leaves the provider column unchanged.
    pub fn set_session_model(
        &self,
        id: &str,
        model: &str,
        provider_id: Option<&str>,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        match provider_id {
            Some(pid) => conn.execute(
                "UPDATE agent_sessions SET model = ?2, provider_id = ?3 WHERE id = ?1",
                params![id, model, pid],
            )?,
            None => conn.execute(
                "UPDATE agent_sessions SET model = ?2 WHERE id = ?1",
                params![id, model],
            )?,
        };
        Ok(())
    }

    /// Read back the per-session system-prompt override (`None` = default).
    pub fn get_session_system_prompt(&self, id: &str) -> Result<Option<String>> {
        let conn = self.pool.get()?;
        let v: Option<String> = conn
            .query_row(
                "SELECT system_prompt_override FROM agent_sessions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(v)
    }

    /// Set (or clear, with `None`) a session's system-prompt override.
    pub fn set_session_system_prompt(&self, id: &str, prompt: Option<&str>) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions SET system_prompt_override = ?2 WHERE id = ?1",
            params![id, prompt],
        )?;
        Ok(())
    }

    /// Delete a session and all of its messages, actions and notes.
    pub fn delete_session(&self, id: &str) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "DELETE FROM agent_messages WHERE session_id = ?1",
            params![id],
        )?;
        conn.execute(
            "DELETE FROM agent_actions WHERE session_id = ?1",
            params![id],
        )?;
        conn.execute(
            "DELETE FROM agent_memory WHERE session_id = ?1",
            params![id],
        )?;
        conn.execute("DELETE FROM agent_sessions WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- providers (NON-SECRET config only; key never stored) ------------

    /// Insert or update a provider config. The key is intentionally NOT a
    /// parameter — this table never holds secrets.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_provider(
        &self,
        id: &str,
        kind: &str,
        name: &str,
        base_url: Option<&str>,
        default_model: &str,
        flags_json: &str,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT INTO llm_providers (id, kind, name, base_url, default_model, flags, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                 kind = excluded.kind,
                 name = excluded.name,
                 base_url = excluded.base_url,
                 default_model = excluded.default_model,
                 flags = excluded.flags",
            params![id, kind, name, base_url, default_model, flags_json, now()],
        )?;
        Ok(())
    }

    pub fn list_providers(&self) -> Result<Vec<LlmProviderRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, kind, name, base_url, default_model, flags, created_at
             FROM llm_providers ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LlmProviderRow {
                id: r.get(0)?,
                kind: r.get(1)?,
                name: r.get(2)?,
                base_url: r.get(3)?,
                default_model: r.get(4)?,
                flags: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn remove_provider(&self, id: &str) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute("DELETE FROM llm_providers WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- messages --------------------------------------------------------

    /// Append a message; `seq` is assigned as max(seq)+1 for the session.
    pub fn append_message(&self, session_id: &str, role: &str, content_json: &str) -> Result<i64> {
        let conn = self.pool.get()?;
        let seq: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(seq), -1) + 1 FROM agent_messages WHERE session_id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        conn.execute(
            "INSERT INTO agent_messages (id, session_id, seq, role, content, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![uuid7(), session_id, seq, role, content_json, now()],
        )?;
        Ok(seq)
    }

    pub fn load_messages(&self, session_id: &str) -> Result<Vec<AgentMessageRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, seq, role, content, created_at FROM agent_messages
             WHERE session_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |r| {
            Ok(AgentMessageRow {
                id: r.get(0)?,
                seq: r.get(1)?,
                role: r.get(2)?,
                content: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- action audit (hash-chained) ------------------------------------

    /// Append a tool-action audit row, extending the session's hash chain.
    /// Returns the new tip hash.
    pub fn append_action(
        &self,
        session_id: &str,
        tool: &str,
        args_digest: &str,
        outcome: &str,
    ) -> Result<String> {
        let conn = self.pool.get()?;
        let (seq, prev): (i64, String) = conn
            .query_row(
                "SELECT COALESCE(MAX(seq), -1) + 1,
                        COALESCE((SELECT this_hash FROM agent_actions
                                  WHERE session_id = ?1 ORDER BY seq DESC LIMIT 1),
                                 (SELECT tip_hash FROM agent_sessions WHERE id = ?1))
                 FROM agent_actions WHERE session_id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, ZERO_TIP.to_string()));

        let created = now();
        let this = chain_hash(
            self.audit_key.as_ref(),
            &prev,
            session_id,
            seq,
            tool,
            args_digest,
            outcome,
            &created,
        );
        conn.execute(
            "INSERT INTO agent_actions
             (id, session_id, seq, tool, args_digest, outcome, prev_hash, this_hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                uuid7(),
                session_id,
                seq,
                tool,
                args_digest,
                outcome,
                prev,
                this,
                created
            ],
        )?;
        conn.execute(
            "UPDATE agent_sessions SET tip_hash = ?2 WHERE id = ?1",
            params![session_id, this],
        )?;
        Ok(this)
    }

    /// List a session's action-audit rows in chain order (`seq` ascending),
    /// read-only, for the governance view. Does not verify the chain — call
    /// [`AgentStore::verify_chain`] / [`AgentStore::verify_chain_detailed`]
    /// for that.
    pub fn list_actions(&self, session_id: &str) -> Result<Vec<AuditActionRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT seq, tool, args_digest, outcome, prev_hash, this_hash, created_at
             FROM agent_actions WHERE session_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |r| {
            Ok(AuditActionRow {
                seq: r.get(0)?,
                tool: r.get(1)?,
                args_digest: r.get(2)?,
                outcome: r.get(3)?,
                prev_hash: r.get(4)?,
                this_hash: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Walk a session's action chain and confirm every link. Returns true
    /// when the chain is intact. Thin wrapper over
    /// [`AgentStore::verify_chain_detailed`].
    pub fn verify_chain(&self, session_id: &str) -> Result<bool> {
        Ok(self.verify_chain_detailed(session_id)?.ok)
    }

    /// Walk a session's action chain and report the first broken link. Each
    /// row must chain off the previous row's `this_hash` (the first off the
    /// session's seed tip), and its recorded `this_hash` must equal the
    /// recomputed `keyed_hash(prev || canonical_record)`. On the first
    /// mismatch, returns `ok = false` with `broken_seq` set to that row's
    /// `seq`.
    ///
    /// After the walk, the last row's `this_hash` is anchored against the
    /// session's independently-stored `tip_hash` (and `ZERO_TIP` for an empty
    /// chain). Deleting the last N rows leaves every surviving link internally
    /// consistent, so without this anchor a tail-truncation would pass; here it
    /// is caught and reported with `truncated = true`.
    ///
    /// If the chain is keyed but the key file is missing, the result cannot be
    /// trusted, so this returns `unverifiable = true` rather than a silent
    /// pass. Rows recorded before the key existed were signed with a key this
    /// install never had. Their links are still checked, and an otherwise
    /// intact chain containing them is `unverifiable`.
    pub fn verify_chain_detailed(&self, session_id: &str) -> Result<AuditVerify> {
        // Keyed, but the key file has gone missing → we cannot authenticate
        // any verdict. Fail safe to "unverifiable" rather than silently pass.
        if let Some(path) = &self.audit_key_path {
            if !path.exists() {
                return Ok(AuditVerify {
                    ok: false,
                    broken_seq: None,
                    truncated: false,
                    unverifiable: true,
                });
            }
        }

        let key_created = self.audit_key_created();
        let mut unverifiable = false;
        let rows = self.list_actions(session_id)?;
        let mut expected_prev = ZERO_TIP.to_string();
        let mut last_hash = ZERO_TIP.to_string();
        let mut next_seq: i64 = 0;
        for row in rows {
            if row.prev_hash != expected_prev {
                return Ok(AuditVerify {
                    ok: false,
                    broken_seq: Some(row.seq),
                    truncated: false,
                    unverifiable: false,
                });
            }
            let recomputed = chain_hash(
                self.audit_key.as_ref(),
                &row.prev_hash,
                session_id,
                row.seq,
                &row.tool,
                &row.args_digest,
                &row.outcome,
                &row.created_at,
            );
            if recomputed != row.this_hash {
                let recorded = row.created_at.parse::<f64>().ok();
                if matches!((recorded, key_created), (Some(at), Some(key)) if at < key) {
                    unverifiable = true;
                    expected_prev = row.this_hash.clone();
                    last_hash = row.this_hash;
                    next_seq = row.seq + 1;
                    continue;
                }
                return Ok(AuditVerify {
                    ok: false,
                    broken_seq: Some(row.seq),
                    truncated: false,
                    unverifiable: false,
                });
            }
            next_seq = row.seq + 1;
            expected_prev = row.this_hash.clone();
            last_hash = row.this_hash;
        }

        // Tail-truncation check: the session's stored tip is written on every
        // append, so it reflects the LAST appended row. If it no longer equals
        // the last surviving row's hash, rows were removed off the end.
        match self.session_tip(session_id)? {
            Some(tip) if tip == last_hash => Ok(AuditVerify {
                ok: !unverifiable,
                broken_seq: None,
                truncated: false,
                unverifiable,
            }),
            Some(_) => Ok(AuditVerify {
                ok: false,
                broken_seq: Some(next_seq),
                truncated: true,
                unverifiable: false,
            }),
            // No session row to anchor against: trust an empty chain only.
            None => Ok(AuditVerify {
                ok: last_hash == ZERO_TIP,
                broken_seq: None,
                truncated: false,
                unverifiable: false,
            }),
        }
    }

    /// When this install's audit key was written, in the same Unix seconds as
    /// an action's `created_at`, also truncated to milliseconds.
    fn audit_key_created(&self) -> Option<f64> {
        let modified = std::fs::metadata(self.audit_key_path.as_ref()?)
            .and_then(|m| m.modified())
            .ok()?;
        let since_epoch = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(since_epoch.as_millis() as f64 / 1000.0)
    }

    /// Read a session's stored `tip_hash` (the running chain head updated on
    /// every [`AgentStore::append_action`]). `None` when the session row is
    /// absent.
    fn session_tip(&self, session_id: &str) -> Result<Option<String>> {
        let conn = self.pool.get()?;
        let tip: Option<String> = conn
            .query_row(
                "SELECT tip_hash FROM agent_sessions WHERE id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(tip)
    }

    // --- engagements (Phase F governance envelope) ----------------------

    /// Create a new engagement. The `auth_doc_hash` is the blake3 digest of
    /// `auth_doc_text`; `created_at` and `confirmed_at` are set to now,
    /// `reconfirmed_at` stays NULL, and airgap defaults off. Returns the id.
    pub fn create_engagement(&self, name: &str, auth_doc_text: &str) -> Result<String> {
        let conn = self.pool.get()?;
        let id = uuid7();
        let hash = blake3::hash(auth_doc_text.as_bytes()).to_hex().to_string();
        let created = now();
        conn.execute(
            "INSERT INTO engagements
             (id, name, auth_doc_hash, auth_doc_text, airgap, created_at, confirmed_at, reconfirmed_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5, NULL)",
            params![id, name, hash, auth_doc_text, created],
        )?;
        Ok(id)
    }

    /// Fetch one engagement by id.
    pub fn get_engagement(&self, id: &str) -> Result<Option<Engagement>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT id, name, auth_doc_hash, auth_doc_text, airgap, created_at, \
                        confirmed_at, reconfirmed_at
                 FROM engagements WHERE id = ?1",
                params![id],
                row_to_engagement,
            )
            .optional()?;
        Ok(row)
    }

    /// List all engagements, newest-first, with the seeded `ad-hoc` default
    /// always present.
    pub fn list_engagements(&self) -> Result<Vec<Engagement>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, auth_doc_hash, auth_doc_text, airgap, created_at, \
                    confirmed_at, reconfirmed_at
             FROM engagements ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], row_to_engagement)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Toggle an engagement's airgap flag.
    pub fn set_engagement_airgap(&self, id: &str, on: bool) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE engagements SET airgap = ?2 WHERE id = ?1",
            params![id, if on { 1 } else { 0 }],
        )?;
        Ok(())
    }

    /// Bind a session to an engagement (or clear with `None`).
    pub fn set_session_engagement(
        &self,
        session_id: &str,
        engagement_id: Option<&str>,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE agent_sessions SET engagement_id = ?2 WHERE id = ?1",
            params![session_id, engagement_id],
        )?;
        Ok(())
    }

    /// Resolve an optional engagement id to a concrete [`Engagement`]: the
    /// named row if present, else the seeded `ad-hoc` default. Used wherever a
    /// session's governing engagement must be known (e.g. the airgap floor).
    pub fn current_or_default_engagement(&self, id: Option<&str>) -> Result<Engagement> {
        if let Some(id) = id {
            if let Some(e) = self.get_engagement(id)? {
                return Ok(e);
            }
        }
        self.get_engagement(DEFAULT_ENGAGEMENT_ID)?.ok_or_else(|| {
            anyhow::anyhow!("seeded default engagement '{DEFAULT_ENGAGEMENT_ID}' missing")
        })
    }

    // --- preferences (v17: operator preference memory) -------------------
    //
    // User-authored preference text, layered into the agent's system prompt
    // each turn (like a global + per-project CLAUDE.md). `scope` is "user" for
    // the global preferences, or an engagement id for that project's.

    /// Read the preference text stored for `scope` (`"user"` = global, else an
    /// engagement id). Returns `None` when nothing is stored for that scope.
    pub fn get_preference(&self, scope: &str) -> Result<Option<String>> {
        let conn = self.pool.get()?;
        let v: Option<String> = conn
            .query_row(
                "SELECT content FROM preferences WHERE scope = ?1",
                params![scope],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v)
    }

    /// Upsert the preference text for `scope`. Empty / whitespace-only content
    /// DELETES the row (so "clear my preferences" leaves no empty block to
    /// inject), rather than storing an empty string.
    pub fn set_preference(&self, scope: &str, content: &str) -> Result<()> {
        let conn = self.pool.get()?;
        if content.trim().is_empty() {
            conn.execute("DELETE FROM preferences WHERE scope = ?1", params![scope])?;
            return Ok(());
        }
        conn.execute(
            "INSERT INTO preferences (scope, content, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(scope) DO UPDATE SET
                 content = excluded.content,
                 updated_at = excluded.updated_at",
            params![scope, content, now()],
        )?;
        Ok(())
    }

    // --- memory ----------------------------------------------------------

    pub fn remember(&self, session_id: Option<&str>, key: Option<&str>, note: &str) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT INTO agent_memory (id, session_id, key, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![uuid7(), session_id, key, note, now()],
        )?;
        Ok(())
    }

    /// Recall notes for a session (plus project-wide notes). Newest first.
    pub fn recall(&self, session_id: Option<&str>, limit: u32) -> Result<Vec<AgentNoteRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, key, note, created_at FROM agent_memory
             WHERE session_id IS NULL OR session_id = ?1
             ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![session_id, limit], |r| {
            Ok(AgentNoteRow {
                id: r.get(0)?,
                key: r.get(1)?,
                note: r.get(2)?,
                created_at: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- working memory (Phase C: notes.remember / notes.recall) ---------
    //
    // These share the `agent_memory` table with the v6 pinboard above but use
    // the v15 `kind` / `content` columns. Every read filters `kind IS NOT
    // NULL`, so the two note surfaces never bleed into each other.

    /// Store one typed working-memory row for `session_id`. Returns its id.
    ///
    /// The v6 `agent_memory.note` column is `NOT NULL`, so a Phase C row
    /// mirrors `content` into `note` to satisfy the legacy constraint; reads
    /// stay disjoint because `memory_query` / `memory_recall` filter on
    /// `kind IS NOT NULL` while the v6 `recall` keys on `key`/`note`.
    pub fn memory_add(&self, session_id: &str, kind: &str, content: &str) -> Result<String> {
        let conn = self.pool.get()?;
        let id = uuid7();
        conn.execute(
            "INSERT INTO agent_memory (id, session_id, key, kind, content, note, created_at)
             VALUES (?1, ?2, NULL, ?3, ?4, ?4, ?5)",
            params![id, session_id, kind, content, now()],
        )?;
        Ok(id)
    }

    /// Query working-memory rows for `session_id`, newest-first, optionally
    /// restricted to a single `kind`.
    pub fn memory_query(
        &self,
        session_id: &str,
        kind: Option<&str>,
        limit: u32,
    ) -> Result<Vec<MemoryRow>> {
        let conn = self.pool.get()?;
        // `stmt` is hoisted to the function scope so it outlives the lazy
        // `MappedRows` the branch's tail expression borrows from it.
        let mut stmt;
        let rows = if let Some(k) = kind {
            stmt = conn.prepare(
                "SELECT id, session_id, kind, content, created_at FROM agent_memory
                 WHERE session_id = ?1 AND kind = ?2
                 ORDER BY created_at DESC, id DESC LIMIT ?3",
            )?;
            stmt.query_map(params![session_id, k, limit], row_to_memory)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt = conn.prepare(
                "SELECT id, session_id, kind, content, created_at FROM agent_memory
                 WHERE session_id = ?1 AND kind IS NOT NULL
                 ORDER BY created_at DESC, id DESC LIMIT ?2",
            )?;
            stmt.query_map(params![session_id, limit], row_to_memory)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        Ok(rows)
    }

    /// Substring recall over working-memory `content` for `session_id`,
    /// newest-first. `%` and `_` in the query are escaped so they match
    /// literally rather than as LIKE wildcards. Dependency-free (plain LIKE).
    pub fn memory_recall(
        &self,
        session_id: &str,
        query: &str,
        limit: u32,
    ) -> Result<Vec<MemoryRow>> {
        let conn = self.pool.get()?;
        let escaped = query
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{escaped}%");
        let mut stmt = conn.prepare(
            "SELECT id, session_id, kind, content, created_at FROM agent_memory
             WHERE session_id = ?1 AND kind IS NOT NULL AND content LIKE ?2 ESCAPE '\\'
             ORDER BY created_at DESC, id DESC LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![session_id, pattern, limit], row_to_memory)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

fn row_to_engagement(r: &rusqlite::Row<'_>) -> rusqlite::Result<Engagement> {
    Ok(Engagement {
        id: r.get(0)?,
        name: r.get(1)?,
        auth_doc_hash: r.get(2)?,
        auth_doc_text: r.get(3)?,
        airgap: r.get::<_, i64>(4)? != 0,
        created_at: r.get(5)?,
        confirmed_at: r.get(6)?,
        reconfirmed_at: r.get(7)?,
    })
}

fn row_to_memory(r: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRow> {
    Ok(MemoryRow {
        id: r.get(0)?,
        session_id: r.get(1)?,
        kind: r.get(2)?,
        content: r.get(3)?,
        created_at: r.get(4)?,
    })
}

#[allow(clippy::too_many_arguments)]
fn chain_hash(
    key: Option<&[u8; 32]>,
    prev: &str,
    session_id: &str,
    seq: i64,
    tool: &str,
    digest: &str,
    outcome: &str,
    created: &str,
) -> String {
    let canonical = format!("{prev}|{session_id}|{seq}|{tool}|{digest}|{outcome}|{created}");
    match key {
        // Keyed: forging a valid link needs the per-install secret, not just
        // DB write access.
        Some(k) => blake3::keyed_hash(k, canonical.as_bytes())
            .to_hex()
            .to_string(),
        // Keyless fallback (legacy / tests).
        None => blake3::hash(canonical.as_bytes()).to_hex().to_string(),
    }
}

/// Load the per-install audit key from `data_dir`, generating and persisting a
/// fresh 32-byte key (0600) on first use. Refuses to silently reset a key of
/// the wrong size (that would orphan the existing chain without a signal).
fn load_or_create_audit_key(data_dir: &Path) -> Result<[u8; 32]> {
    let path = data_dir.join(AUDIT_KEY_FILE);
    match std::fs::read(&path) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes);
            Ok(k)
        }
        Ok(bytes) => anyhow::bail!(
            "audit key {} is {} bytes, expected 32 (refusing to silently reset)",
            path.display(),
            bytes.len()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(data_dir)?;
            let key = random_key();
            write_key_restricted(&path, &key)?;
            Ok(key)
        }
        Err(e) => Err(e.into()),
    }
}

/// 32 bytes from the OS CSPRNG. Sourced from two v4 UUIDs (each backed by
/// `getrandom`, ~122 bits of entropy) to avoid pulling in a separate RNG
/// dependency; ~244 bits total, far beyond brute force for this
/// defense-in-depth key.
fn random_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    key
}

/// Write the key with owner-only (0600) permissions on unix; best-effort
/// elsewhere. The file is created exclusively for the caller's use.
fn write_key_restricted(path: &Path, key: &[u8; 32]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(key)?;
        f.flush()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, key)?;
    }
    Ok(())
}

fn now() -> String {
    // RFC3339-ish; the exact clock doesn't matter for ordering (seq does).
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

fn uuid7() -> String {
    uuid::Uuid::now_v7().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IngestActor;

    fn setup() -> (AgentStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let (_actor, _ingest, pool) =
            IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
        (AgentStore::new(pool), dir)
    }

    fn seed_session(st: &AgentStore) -> String {
        let id = uuid7();
        st.create_session(&id, "m", "anthropic", "sys").unwrap();
        id
    }

    // --- Part 1: audit chain exposure ---------------------------------

    #[test]
    fn list_actions_returns_appended_rows_in_order() {
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        st.append_action(&sid, "proxy.get", "b3:a", "ok").unwrap();
        st.append_action(&sid, "repeater.send", "b3:b", "ok")
            .unwrap();
        st.append_action(&sid, "intruder.launch", "b3:c", "error")
            .unwrap();

        let rows = st.list_actions(&sid).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert_eq!(rows[0].tool, "proxy.get");
        assert_eq!(rows[2].outcome, "error");
        // Each row's prev_hash links to the previous row's this_hash.
        assert_eq!(rows[1].prev_hash, rows[0].this_hash);
        assert_eq!(rows[2].prev_hash, rows[1].this_hash);
    }

    #[test]
    fn verify_passes_on_intact_chain() {
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        for i in 0..5 {
            st.append_action(&sid, "tool", &format!("b3:{i}"), "ok")
                .unwrap();
        }
        assert!(st.verify_chain(&sid).unwrap());
        let detail = st.verify_chain_detailed(&sid).unwrap();
        assert!(detail.ok);
        assert_eq!(detail.broken_seq, None);
        // An empty chain is trivially intact.
        let empty = seed_session(&st);
        assert!(st.verify_chain(&empty).unwrap());
    }

    #[test]
    fn tamper_is_detected_with_broken_seq() {
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        for i in 0..4 {
            st.append_action(&sid, "tool", &format!("b3:{i}"), "ok")
                .unwrap();
        }
        // Tamper directly in SQL: flip row seq=2's recorded outcome/digest
        // without recomputing its this_hash. verify must now fail at seq 2.
        {
            let conn = st.pool.get().unwrap();
            conn.execute(
                "UPDATE agent_actions SET args_digest = 'b3:TAMPERED', outcome = 'error'
                 WHERE session_id = ?1 AND seq = 2",
                params![sid],
            )
            .unwrap();
        }
        assert!(!st.verify_chain(&sid).unwrap());
        let detail = st.verify_chain_detailed(&sid).unwrap();
        assert!(!detail.ok);
        assert_eq!(detail.broken_seq, Some(2));
    }

    /// A keyed store writes + verifies its own chain over a 0600 key file.
    fn setup_keyed() -> (AgentStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let (_actor, _ingest, pool) =
            IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
        let st = AgentStore::with_audit_key(pool, dir.path()).unwrap();
        (st, dir)
    }

    // Fix 2: a silent tail-truncation (deleting the last rows, leaving every
    // surviving link internally consistent) must be caught via the session tip
    // anchor — the per-link walk alone cannot see it.
    #[test]
    fn tail_truncation_is_detected() {
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        for i in 0..5 {
            st.append_action(&sid, "tool", &format!("b3:{i}"), "ok")
                .unwrap();
        }
        assert!(st.verify_chain(&sid).unwrap());

        // Delete the last two rows directly, WITHOUT touching the session tip.
        {
            let conn = st.pool.get().unwrap();
            conn.execute(
                "DELETE FROM agent_actions WHERE session_id = ?1 AND seq >= 3",
                params![sid],
            )
            .unwrap();
        }

        let detail = st.verify_chain_detailed(&sid).unwrap();
        assert!(!detail.ok, "truncated chain must not verify");
        assert!(detail.truncated, "the truncation flag is set");
        assert_eq!(detail.broken_seq, Some(3), "first missing seq");
        assert!(!st.verify_chain(&sid).unwrap());
    }

    #[test]
    fn full_truncation_is_detected() {
        // Deleting ALL rows leaves the session tip non-ZERO → still caught.
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        for i in 0..3 {
            st.append_action(&sid, "tool", &format!("b3:{i}"), "ok")
                .unwrap();
        }
        {
            let conn = st.pool.get().unwrap();
            conn.execute(
                "DELETE FROM agent_actions WHERE session_id = ?1",
                params![sid],
            )
            .unwrap();
        }
        let detail = st.verify_chain_detailed(&sid).unwrap();
        assert!(!detail.ok);
        assert!(detail.truncated);
        assert_eq!(detail.broken_seq, Some(0));
    }

    // Fix 3: keyed chain — tamper still detected under a key.
    #[test]
    fn keyed_chain_builds_and_detects_tamper() {
        let (st, _dir) = setup_keyed();
        let sid = seed_session(&st);
        for i in 0..3 {
            st.append_action(&sid, "tool", &format!("b3:{i}"), "ok")
                .unwrap();
        }
        assert!(st.verify_chain(&sid).unwrap(), "keyed chain verifies");
        {
            let conn = st.pool.get().unwrap();
            conn.execute(
                "UPDATE agent_actions SET outcome = 'tampered' WHERE session_id = ?1 AND seq = 1",
                params![sid],
            )
            .unwrap();
        }
        let detail = st.verify_chain_detailed(&sid).unwrap();
        assert!(!detail.ok);
        assert_eq!(detail.broken_seq, Some(1));
    }

    // Fix 3: a chain written under one key must NOT verify under another — the
    // keyed hash makes the chain unforgeable without the per-install secret.
    #[test]
    fn chain_written_with_one_key_fails_under_another() {
        let dir = tempfile::tempdir().unwrap();
        let (_actor, _ingest, pool) =
            IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
        // Two distinct key dirs over the SAME DB pool → two different keys.
        let st_a = AgentStore::with_audit_key(pool.clone(), &dir.path().join("a")).unwrap();
        let st_b = AgentStore::with_audit_key(pool.clone(), &dir.path().join("b")).unwrap();
        let sid = seed_session(&st_a);
        for i in 0..3 {
            st_a.append_action(&sid, "tool", &format!("b3:{i}"), "ok")
                .unwrap();
        }
        assert!(st_a.verify_chain(&sid).unwrap(), "correct key verifies");
        let detail = st_b.verify_chain_detailed(&sid).unwrap();
        assert!(!detail.ok, "wrong key must fail verification");
        assert_eq!(detail.broken_seq, Some(0), "mismatch at the first row");
    }

    // An imported workspace gets a new key, so its older rows cannot be
    // authenticated. That is not tampering, but changes made since still are.
    #[test]
    fn rows_older_than_the_key_are_unverifiable() {
        let dir = tempfile::tempdir().unwrap();
        let (_actor, _ingest, pool) =
            IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
        let old = AgentStore::with_audit_key(pool.clone(), &dir.path().join("old")).unwrap();
        let sid = seed_session(&old);
        for _ in 0..2 {
            old.append_action(&sid, "tool", "b3:x", "ok").unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        let new = AgentStore::with_audit_key(pool.clone(), &dir.path().join("new")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        for _ in 0..2 {
            new.append_action(&sid, "tool", "b3:x", "ok").unwrap();
        }
        let detail = new.verify_chain_detailed(&sid).unwrap();
        assert!(detail.unverifiable && !detail.ok);
        assert_eq!(detail.broken_seq, None);

        let alter = "UPDATE agent_actions SET tool = 'other' WHERE seq = 3";
        pool.get().unwrap().execute(alter, []).unwrap();
        let detail = new.verify_chain_detailed(&sid).unwrap();
        assert!(!detail.unverifiable && !detail.ok);
        assert_eq!(detail.broken_seq, Some(3));
    }

    // Fix 3: if the key file is gone at verify time, report unverifiable
    // rather than silently passing.
    #[test]
    fn missing_key_file_reports_unverifiable() {
        let (st, dir) = setup_keyed();
        let sid = seed_session(&st);
        st.append_action(&sid, "tool", "b3:x", "ok").unwrap();
        assert!(st.verify_chain(&sid).unwrap());

        std::fs::remove_file(dir.path().join(AUDIT_KEY_FILE)).unwrap();
        let detail = st.verify_chain_detailed(&sid).unwrap();
        assert!(detail.unverifiable, "missing key → unverifiable");
        assert!(!detail.ok, "unverifiable is not a pass");
    }

    #[cfg(unix)]
    #[test]
    fn audit_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_st, dir) = setup_keyed();
        let meta = std::fs::metadata(dir.path().join(AUDIT_KEY_FILE)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "key file is 0600");
    }

    #[test]
    fn keyed_and_keyless_hashes_differ() {
        // Same canonical input hashes differently with vs without a key, so a
        // keyless forger's recomputation cannot match a keyed row.
        let key = [7u8; 32];
        let keyless = chain_hash(None, ZERO_TIP, "s", 0, "tool", "b3:a", "ok", "1.000");
        let keyed = chain_hash(Some(&key), ZERO_TIP, "s", 0, "tool", "b3:a", "ok", "1.000");
        assert_ne!(keyless, keyed);
    }

    // --- Part 2: engagement envelope ----------------------------------

    #[test]
    fn create_engagement_computes_stable_hash_and_confirmed_at() {
        let (st, _dir) = setup();
        let id = st
            .create_engagement("Acme pentest", "We authorize testing of acme.example")
            .unwrap();
        let e = st.get_engagement(&id).unwrap().unwrap();
        assert_eq!(e.name, "Acme pentest");
        assert!(e.confirmed_at.is_some());
        assert!(!e.airgap);
        // Hash is the blake3 of the text — stable + matches a recompute.
        let expected = blake3::hash(b"We authorize testing of acme.example")
            .to_hex()
            .to_string();
        assert_eq!(e.auth_doc_hash.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn list_includes_seeded_ad_hoc_default() {
        let (st, _dir) = setup();
        let list = st.list_engagements().unwrap();
        assert!(list.iter().any(|e| e.id == DEFAULT_ENGAGEMENT_ID));
        // The default is resolvable and reports airgap off.
        let def = st.current_or_default_engagement(None).unwrap();
        assert_eq!(def.id, DEFAULT_ENGAGEMENT_ID);
        assert!(!def.airgap);
    }

    #[test]
    fn session_without_engagement_resolves_to_ad_hoc() {
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        let row = st.get_session(&sid).unwrap().unwrap();
        assert_eq!(row.engagement_id, None);
        let resolved = st
            .current_or_default_engagement(row.engagement_id.as_deref())
            .unwrap();
        assert_eq!(resolved.id, DEFAULT_ENGAGEMENT_ID);
    }

    #[test]
    fn set_session_engagement_binds_and_resolves() {
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        let eid = st.create_engagement("Scoped", "auth text").unwrap();
        st.set_session_engagement(&sid, Some(&eid)).unwrap();
        let row = st.get_session(&sid).unwrap().unwrap();
        assert_eq!(row.engagement_id.as_deref(), Some(eid.as_str()));
        let resolved = st
            .current_or_default_engagement(row.engagement_id.as_deref())
            .unwrap();
        assert_eq!(resolved.id, eid);
    }

    #[test]
    fn list_sessions_for_engagement_scopes_and_folds_legacy_into_ad_hoc() {
        let (st, _dir) = setup();
        // A legacy session (NULL engagement) + one explicitly bound to ad-hoc
        // + one bound to a distinct project engagement.
        let legacy = seed_session(&st);
        let adhoc = seed_session(&st);
        st.set_session_engagement(&adhoc, Some(DEFAULT_ENGAGEMENT_ID))
            .unwrap();
        let eid = st.create_engagement("Project X", "auth").unwrap();
        let scoped = seed_session(&st);
        st.set_session_engagement(&scoped, Some(&eid)).unwrap();

        // The project engagement sees only its own session.
        let proj = st.list_sessions_for_engagement(&eid, 100).unwrap();
        assert_eq!(proj.len(), 1);
        assert_eq!(proj[0].id, scoped);

        // The ad-hoc default sees BOTH the explicitly-bound and the legacy
        // NULL session (which resolves to ad-hoc), but not the project one.
        let adhoc_list = st
            .list_sessions_for_engagement(DEFAULT_ENGAGEMENT_ID, 100)
            .unwrap();
        let ids: Vec<&str> = adhoc_list.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(adhoc_list.len(), 2, "legacy NULL + explicit ad-hoc");
        assert!(ids.contains(&legacy.as_str()));
        assert!(ids.contains(&adhoc.as_str()));
        assert!(!ids.contains(&scoped.as_str()));
    }

    #[test]
    fn airgap_toggle_persists() {
        let (st, _dir) = setup();
        let eid = st.create_engagement("Air", "auth").unwrap();
        assert!(!st.get_engagement(&eid).unwrap().unwrap().airgap);
        st.set_engagement_airgap(&eid, true).unwrap();
        assert!(st.get_engagement(&eid).unwrap().unwrap().airgap);
        st.set_engagement_airgap(&eid, false).unwrap();
        assert!(!st.get_engagement(&eid).unwrap().unwrap().airgap);
    }

    #[test]
    fn preference_upsert_get_roundtrip() {
        let (st, _dir) = setup();
        // Nothing stored yet.
        assert_eq!(st.get_preference("user").unwrap(), None);

        // Set global + a project-scoped preference.
        st.set_preference("user", "Always explain before acting.")
            .unwrap();
        st.set_preference("proj-1", "Target is staging only.")
            .unwrap();
        assert_eq!(
            st.get_preference("user").unwrap().as_deref(),
            Some("Always explain before acting.")
        );
        assert_eq!(
            st.get_preference("proj-1").unwrap().as_deref(),
            Some("Target is staging only.")
        );

        // Upsert overwrites in place.
        st.set_preference("user", "Prefer read-only tools.")
            .unwrap();
        assert_eq!(
            st.get_preference("user").unwrap().as_deref(),
            Some("Prefer read-only tools.")
        );

        // Empty content deletes the row.
        st.set_preference("user", "   ").unwrap();
        assert_eq!(st.get_preference("user").unwrap(), None);
        // The project scope is untouched by clearing the global one.
        assert_eq!(
            st.get_preference("proj-1").unwrap().as_deref(),
            Some("Target is staging only.")
        );
    }

    #[test]
    fn migration_is_additive_existing_rows_preserved() {
        // A session created before any engagement exists keeps working and
        // its data is untouched; the engagement column is simply NULL.
        let (st, _dir) = setup();
        let sid = seed_session(&st);
        st.append_action(&sid, "tool", "b3:x", "ok").unwrap();
        st.set_title(&sid, "my session").unwrap();

        let row = st.get_session(&sid).unwrap().unwrap();
        assert_eq!(row.title.as_deref(), Some("my session"));
        assert_eq!(row.engagement_id, None);
        assert_eq!(st.list_actions(&sid).unwrap().len(), 1);
        assert!(st.verify_chain(&sid).unwrap());
    }
}
