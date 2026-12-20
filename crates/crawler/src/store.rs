//! SQLite persistence for crawls over the shared `r2d2` pool. The `crawls` and
//! `crawl_nodes` tables are migrated by `artemis_history`; this store only reads
//! and writes them.

use crate::{CrawlMode, CrawlState, Discovered};
use anyhow::Result;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::params;

/// A `crawls` row.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CrawlRow {
    pub id: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub mode: String,
    pub status: String,
    /// JSON array of seed URLs.
    pub seeds: String,
    pub budget_json: String,
    pub requests_sent: u32,
    pub pages_seen: u32,
}

/// A `crawl_nodes` row.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CrawlNodeRow {
    pub id: String,
    pub crawl_id: String,
    pub url: String,
    pub method: String,
    pub via: String,
    pub depth: u32,
    /// JSON array of param names.
    pub params: Option<String>,
    pub exchange_id: Option<String>,
    pub created_at: String,
}

/// Persistence for `crawls` / `crawl_nodes`. Cheap to clone.
#[derive(Clone)]
pub struct CrawlStore {
    pool: Pool<SqliteConnectionManager>,
}

impl CrawlStore {
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        Self { pool }
    }

    /// Insert a new `running` crawl row.
    pub fn create_crawl(
        &self,
        id: &str,
        mode: CrawlMode,
        seeds: &[String],
        budget_json: &str,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT INTO crawls
             (id, started_at, finished_at, mode, status, seeds, budget_json,
              requests_sent, pages_seen)
             VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, 0, 0)",
            params![
                id,
                now(),
                mode.as_str(),
                CrawlState::Running.as_str(),
                serde_json::to_string(seeds)?,
                budget_json,
            ],
        )?;
        Ok(())
    }

    /// Update the live progress counters on a crawl row.
    pub fn update_progress(&self, id: &str, requests_sent: u32, pages_seen: u32) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE crawls SET requests_sent = ?2, pages_seen = ?3 WHERE id = ?1",
            params![id, requests_sent as i64, pages_seen as i64],
        )?;
        Ok(())
    }

    /// Mark a crawl finished with a terminal status (`done` or `aborted`),
    /// stamping `finished_at`.
    pub fn finish_crawl(&self, id: &str, status: CrawlState) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE crawls SET status = ?2, finished_at = ?3 WHERE id = ?1",
            params![id, status.as_str(), now()],
        )?;
        Ok(())
    }

    /// Insert one `crawl_nodes` row from a [`Discovered`] node.
    pub fn insert_node(&self, crawl_id: &str, d: &Discovered) -> Result<String> {
        let conn = self.pool.get()?;
        let node_id = uuid::Uuid::now_v7().to_string();
        let params_json = if d.params.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&d.params)?)
        };
        conn.execute(
            "INSERT INTO crawl_nodes
             (id, crawl_id, url, method, via, depth, params, exchange_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                node_id,
                crawl_id,
                d.url,
                d.method,
                d.via.as_str(),
                d.depth as i64,
                params_json,
                d.exchange_id,
                now(),
            ],
        )?;
        Ok(node_id)
    }

    /// All nodes for a crawl, oldest first.
    pub fn list_nodes(&self, crawl_id: &str) -> Result<Vec<CrawlNodeRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, crawl_id, url, method, via, depth, params, exchange_id, created_at
             FROM crawl_nodes WHERE crawl_id = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![crawl_id], |r| {
            Ok(CrawlNodeRow {
                id: r.get(0)?,
                crawl_id: r.get(1)?,
                url: r.get(2)?,
                method: r.get(3)?,
                via: r.get(4)?,
                depth: r.get::<_, i64>(5)? as u32,
                params: r.get(6)?,
                exchange_id: r.get(7)?,
                created_at: r.get(8)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// One crawl row by id.
    pub fn get_crawl(&self, id: &str) -> Result<Option<CrawlRow>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT id, started_at, finished_at, mode, status, seeds, budget_json,
                        requests_sent, pages_seen
                 FROM crawls WHERE id = ?1",
                params![id],
                |r| {
                    Ok(CrawlRow {
                        id: r.get(0)?,
                        started_at: r.get(1)?,
                        finished_at: r.get(2)?,
                        mode: r.get(3)?,
                        status: r.get(4)?,
                        seeds: r.get(5)?,
                        budget_json: r.get(6)?,
                        requests_sent: r.get::<_, i64>(7)? as u32,
                        pages_seen: r.get::<_, i64>(8)? as u32,
                    })
                },
            )
            .ok();
        Ok(row)
    }
}

/// ISO-8601 UTC timestamp, matching the format the ingest actor writes.
fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Iso8601::DEFAULT)
        .unwrap_or_default()
}
