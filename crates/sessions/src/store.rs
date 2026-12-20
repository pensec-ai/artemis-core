use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::Bytes;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::params;
use std::collections::HashSet;
use uuid::Uuid;

use crate::jar::CookieJar;
use crate::logout::LogoutDetector;
use crate::macros::{Extract, Inject, Macro, MacroStep};
use crate::SessionRule;

/// A stored macro without its steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroSummary {
    pub id: Uuid,
    pub name: String,
    pub step_count: u32,
    pub updated_at: String,
}

/// Macro / cookie-jar / session-rule persistence over the shared SQLite pool.
#[derive(Clone)]
pub struct SessionStore {
    pool: Pool<SqliteConnectionManager>,
}

impl SessionStore {
    /// Wrap a pool. The caller must have run the schema migration (the session
    /// tables are created at schema v12).
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        SessionStore { pool }
    }

    // ---- macros ----------------------------------------------------------

    /// Insert or replace a macro and all of its steps.
    pub fn save_macro(&self, m: &Macro) -> Result<()> {
        let mut conn = self.pool.get()?;
        let now = now_rfc3339();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO macros (id, name, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(id) DO UPDATE SET name = ?2, updated_at = ?3",
            params![m.id.to_string(), m.name, now],
        )?;
        tx.execute(
            "DELETE FROM macro_steps WHERE macro_id = ?1",
            params![m.id.to_string()],
        )?;
        for step in &m.steps {
            tx.execute(
                "INSERT INTO macro_steps
                 (id, macro_id, seq, scheme, host, port, request_blob, extract, inject)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    Uuid::now_v7().to_string(),
                    m.id.to_string(),
                    step.seq,
                    step.scheme,
                    step.host,
                    step.port,
                    B64.encode(&step.raw),
                    serde_json::to_string(&step.extract)?,
                    serde_json::to_string(&step.inject)?,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Fetch a macro (with steps ordered by `seq`) by id.
    pub fn get_macro(&self, id: Uuid) -> Result<Option<Macro>> {
        let conn = self.pool.get()?;
        let name: Option<String> = conn
            .query_row(
                "SELECT name FROM macros WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .ok();
        let Some(name) = name else { return Ok(None) };

        let mut stmt = conn.prepare(
            "SELECT seq, scheme, host, port, request_blob, extract, inject
             FROM macro_steps WHERE macro_id = ?1 ORDER BY seq ASC",
        )?;
        let steps = stmt
            .query_map(params![id.to_string()], step_from_sql)?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .into_iter()
            .collect::<Result<Vec<_>>>()?;

        Ok(Some(Macro { id, name, steps }))
    }

    /// List all macros, most recently updated first.
    pub fn list_macros(&self) -> Result<Vec<MacroSummary>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT m.id, m.name,
                    (SELECT COUNT(*) FROM macro_steps s WHERE s.macro_id = m.id),
                    m.updated_at
             FROM macros m ORDER BY m.updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let id: String = r.get(0)?;
            let name: String = r.get(1)?;
            let count: i64 = r.get(2)?;
            let updated_at: String = r.get(3)?;
            Ok((id, name, count as u32, updated_at))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, step_count, updated_at) = row?;
            out.push(MacroSummary {
                id: Uuid::parse_str(&id)?,
                name,
                step_count,
                updated_at,
            });
        }
        Ok(out)
    }

    /// Delete a macro and its steps.
    pub fn delete_macro(&self, id: Uuid) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM macro_steps WHERE macro_id = ?1",
            params![id.to_string()],
        )?;
        tx.execute("DELETE FROM macros WHERE id = ?1", params![id.to_string()])?;
        tx.commit()?;
        Ok(())
    }

    // ---- cookie jars -----------------------------------------------------

    /// Insert or replace the cookie jar owned by `rule_id`. The jar row shares
    /// the rule id as its primary key (one jar per rule).
    pub fn save_cookie_jar(&self, rule_id: Uuid, jar: &CookieJar) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT OR REPLACE INTO cookie_jars (id, rule_id, cookies, updated_at)
             VALUES (?1, ?1, ?2, ?3)",
            params![rule_id.to_string(), jar.to_json(), now_rfc3339()],
        )?;
        Ok(())
    }

    /// Load the cookie jar owned by `rule_id` (empty jar if none stored).
    pub fn load_cookie_jar(&self, rule_id: Uuid) -> Result<CookieJar> {
        let conn = self.pool.get()?;
        let cookies: Option<String> = conn
            .query_row(
                "SELECT cookies FROM cookie_jars WHERE rule_id = ?1",
                params![rule_id.to_string()],
                |r| r.get(0),
            )
            .ok();
        Ok(cookies
            .map(|c| CookieJar::from_json(&c))
            .unwrap_or_default())
    }

    // ---- session rules ---------------------------------------------------

    /// Insert or replace a session rule.
    pub fn save_rule(&self, rule: &SessionRule) -> Result<()> {
        let conn = self.pool.get()?;
        let tools: Vec<String> = rule.tools.iter().cloned().collect();
        conn.execute(
            "INSERT OR REPLACE INTO session_rules
             (id, name, enabled, position, host_suffix, path_prefix, tools, macro_id, logout_detector)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                rule.id.to_string(),
                rule.name,
                rule.enabled as i64,
                rule.position,
                rule.host_suffix,
                rule.path_prefix,
                serde_json::to_string(&tools)?,
                rule.macro_id.map(|m| m.to_string()),
                serde_json::to_string(&rule.logout)?,
            ],
        )?;
        Ok(())
    }

    /// Delete a session rule and its cookie jar.
    pub fn delete_rule(&self, id: Uuid) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM cookie_jars WHERE rule_id = ?1",
            params![id.to_string()],
        )?;
        tx.execute(
            "DELETE FROM session_rules WHERE id = ?1",
            params![id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fetch a session rule by id.
    pub fn get_rule(&self, id: Uuid) -> Result<Option<SessionRule>> {
        let conn = self.pool.get()?;
        let rule = conn
            .query_row(
                "SELECT id, name, enabled, position, host_suffix, path_prefix,
                        tools, macro_id, logout_detector
                 FROM session_rules WHERE id = ?1",
                params![id.to_string()],
                rule_from_sql,
            )
            .ok()
            .transpose()?;
        Ok(rule)
    }

    /// List all session rules ordered by `position` (first match wins).
    pub fn list_rules(&self) -> Result<Vec<SessionRule>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, position, host_suffix, path_prefix,
                    tools, macro_id, logout_detector
             FROM session_rules ORDER BY position ASC",
        )?;
        let rows = stmt.query_map([], rule_from_sql)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }
}

fn step_from_sql(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<MacroStep>> {
    let seq: u32 = r.get(0)?;
    let scheme: String = r.get(1)?;
    let host: String = r.get(2)?;
    let port: u16 = r.get(3)?;
    let blob: String = r.get(4)?;
    let extract: Option<String> = r.get(5)?;
    let inject: Option<String> = r.get(6)?;
    Ok(build_step(seq, scheme, host, port, blob, extract, inject))
}

#[allow(clippy::too_many_arguments)]
fn build_step(
    seq: u32,
    scheme: String,
    host: String,
    port: u16,
    blob: String,
    extract: Option<String>,
    inject: Option<String>,
) -> Result<MacroStep> {
    let raw = B64
        .decode(blob.as_bytes())
        .map_err(|e| anyhow!("bad request_blob base64: {e}"))?;
    let extract: Vec<Extract> = match extract {
        Some(s) => serde_json::from_str(&s)?,
        None => Vec::new(),
    };
    let inject: Vec<Inject> = match inject {
        Some(s) => serde_json::from_str(&s)?,
        None => Vec::new(),
    };
    Ok(MacroStep {
        seq,
        scheme,
        host,
        port,
        raw: Bytes::from(raw),
        extract,
        inject,
    })
}

fn rule_from_sql(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<SessionRule>> {
    let id: String = r.get(0)?;
    let name: String = r.get(1)?;
    let enabled: i64 = r.get(2)?;
    let position: i64 = r.get(3)?;
    let host_suffix: Option<String> = r.get(4)?;
    let path_prefix: Option<String> = r.get(5)?;
    let tools: String = r.get(6)?;
    let macro_id: Option<String> = r.get(7)?;
    let logout: Option<String> = r.get(8)?;
    Ok(build_rule(
        id,
        name,
        enabled,
        position,
        host_suffix,
        path_prefix,
        tools,
        macro_id,
        logout,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_rule(
    id: String,
    name: String,
    enabled: i64,
    position: i64,
    host_suffix: Option<String>,
    path_prefix: Option<String>,
    tools: String,
    macro_id: Option<String>,
    logout: Option<String>,
) -> Result<SessionRule> {
    let tools: HashSet<String> = serde_json::from_str(&tools).unwrap_or_default();
    let macro_id = match macro_id {
        Some(s) => Some(Uuid::parse_str(&s)?),
        None => None,
    };
    let logout: LogoutDetector = match logout {
        Some(s) => serde_json::from_str(&s).unwrap_or_default(),
        None => LogoutDetector::default(),
    };
    Ok(SessionRule {
        id: Uuid::parse_str(&id)?,
        name,
        enabled: enabled != 0,
        position: position as i32,
        host_suffix,
        path_prefix,
        tools,
        macro_id,
        logout,
    })
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}
