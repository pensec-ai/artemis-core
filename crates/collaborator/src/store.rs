use anyhow::Result;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::params;

use crate::{FindingHint, Interaction, InteractionKind, Payload};

/// A persisted payload row: the minted [`Payload`] plus its
/// [`FindingHint`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PayloadRow {
    /// The minted payload.
    pub payload: Payload,
    /// What the payload was bound to.
    pub hint: FindingHint,
}

/// Payload + interaction persistence over the shared SQLite pool.
#[derive(Clone)]
pub struct CollabStore {
    pool: Pool<SqliteConnectionManager>,
}

impl CollabStore {
    /// Wrap a pool. The caller is responsible for having run the schema
    /// migration (the collaborator tables are created at schema v9).
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        CollabStore { pool }
    }

    /// Persist a minted payload and the hint it is bound to. Idempotent on
    /// `cid` (an existing row is replaced).
    pub fn save_payload(&self, payload: &Payload, hint: &FindingHint) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT OR REPLACE INTO collab_payloads
             (cid, host, http_url, smtp_addr, rule_id, host_target, port, path,
              insertion_point, issued_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                payload.cid,
                payload.host,
                payload.http_url,
                payload.smtp_addr,
                hint.rule_id,
                hint.host_target,
                hint.port,
                hint.path,
                hint.insertion_point,
                payload.issued_at,
            ],
        )?;
        Ok(())
    }

    /// Fetch a payload row by `cid`.
    pub fn get_payload(&self, cid: &str) -> Result<Option<PayloadRow>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT cid, host, http_url, smtp_addr, rule_id, host_target, port, path,
                        insertion_point, issued_at
                 FROM collab_payloads WHERE cid = ?1",
                params![cid],
                payload_row_from_sql,
            )
            .ok();
        Ok(row)
    }

    /// List all payload rows, most recently issued first.
    pub fn list_payloads(&self) -> Result<Vec<PayloadRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT cid, host, http_url, smtp_addr, rule_id, host_target, port, path,
                    insertion_point, issued_at
             FROM collab_payloads ORDER BY issued_at DESC",
        )?;
        let rows = stmt.query_map([], payload_row_from_sql)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Persist an inbound interaction.
    pub fn save_interaction(&self, i: &Interaction) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT OR REPLACE INTO collab_interactions
             (id, cid, kind, remote_addr, received_at, query, raw_blob, finding_id)
             VALUES (?1,?2,?3,?4,?5,?6,?7, (SELECT finding_id FROM collab_interactions WHERE id = ?1))",
            params![
                i.id,
                i.cid,
                i.kind.as_str(),
                i.remote_addr,
                i.received_at,
                i.query,
                i.raw_request_b64,
            ],
        )?;
        Ok(())
    }

    /// Fetch one interaction by id.
    pub fn get_interaction(&self, id: &str) -> Result<Option<Interaction>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT id, cid, kind, remote_addr, received_at, query, raw_blob
                 FROM collab_interactions WHERE id = ?1",
                params![id],
                interaction_from_sql,
            )
            .ok()
            .transpose()?;
        Ok(row)
    }

    /// All interactions recorded for a `cid`, oldest first.
    pub fn list_interactions_by_cid(&self, cid: &str) -> Result<Vec<Interaction>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, cid, kind, remote_addr, received_at, query, raw_blob
             FROM collab_interactions WHERE cid = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![cid], interaction_from_sql)?;
        collect_interactions(rows)
    }

    /// All interactions with an id strictly greater than `cursor`
    /// (empty cursor = everything), oldest first.
    pub fn list_interactions_since(&self, cursor: &str) -> Result<Vec<Interaction>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, cid, kind, remote_addr, received_at, query, raw_blob
             FROM collab_interactions WHERE id > ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![cursor], interaction_from_sql)?;
        collect_interactions(rows)
    }

    /// The most recent interactions, newest first.
    pub fn list_recent_interactions(&self, limit: u32) -> Result<Vec<Interaction>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, cid, kind, remote_addr, received_at, query, raw_blob
             FROM collab_interactions ORDER BY received_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], interaction_from_sql)?;
        collect_interactions(rows)
    }

    /// Link an interaction to the finding it confirmed.
    /// Returns `true` if the interaction existed.
    pub fn mark_correlated(&self, interaction_id: &str, finding_id: &str) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute(
            "UPDATE collab_interactions SET finding_id = ?2 WHERE id = ?1",
            params![interaction_id, finding_id],
        )?;
        Ok(n > 0)
    }

    /// The finding id an interaction has been correlated to, if any.
    pub fn correlated_finding(&self, interaction_id: &str) -> Result<Option<String>> {
        let conn = self.pool.get()?;
        let fid: Option<String> = conn
            .query_row(
                "SELECT finding_id FROM collab_interactions WHERE id = ?1",
                params![interaction_id],
                |r| r.get(0),
            )
            .ok()
            .flatten();
        Ok(fid)
    }
}

/// Drain a `query_map` of `interaction_from_sql` rows, surfacing either the
/// row-read error or the inner kind-parse error.
fn collect_interactions<I>(rows: I) -> Result<Vec<Interaction>>
where
    I: Iterator<Item = rusqlite::Result<Result<Interaction>>>,
{
    let mut out = Vec::new();
    for row in rows {
        out.push(row??);
    }
    Ok(out)
}

fn payload_row_from_sql(r: &rusqlite::Row<'_>) -> rusqlite::Result<PayloadRow> {
    Ok(PayloadRow {
        payload: Payload {
            cid: r.get(0)?,
            host: r.get(1)?,
            http_url: r.get(2)?,
            smtp_addr: r.get(3)?,
            issued_at: r.get(9)?,
        },
        hint: FindingHint {
            rule_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            host_target: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            port: r.get::<_, Option<i64>>(6)?.unwrap_or(0) as u16,
            path: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
            insertion_point: r.get(8)?,
        },
    })
}

/// Map a row to an `Interaction`. The outer `rusqlite::Result` is the
/// row-read; the inner one guards the `kind` enum parse.
fn interaction_from_sql(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Interaction>> {
    let kind_str: String = r.get(2)?;
    let Some(kind) = InteractionKind::parse(&kind_str) else {
        return Ok(Err(anyhow::anyhow!(
            "unknown interaction kind {kind_str:?}"
        )));
    };
    Ok(Ok(Interaction {
        id: r.get(0)?,
        cid: r.get(1)?,
        kind,
        remote_addr: r.get(3)?,
        received_at: r.get(4)?,
        query: r.get(5)?,
        raw_request_b64: r.get(6)?,
    }))
}
