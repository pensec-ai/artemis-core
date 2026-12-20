//! History store: SQLite (metadata + indices + FTS) plus a content-addressed
//! blob store on disk for bodies. Single writer actor; bounded mpsc; batched
//! INSERTs every 100 rows or 50 ms.

pub mod schema;

use std::path::Path;

use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;

/// The shared SQLite connection pool type, re-exported so downstream crates can
/// name it without depending on r2d2 directly.
pub type SqlitePool = Pool<SqliteConnectionManager>;

/// The schema version a freshly-migrated DB is at (the number of migrations).
pub fn current_schema_version() -> u32 {
    schema::MIGRATIONS.len() as u32
}

/// Write a consistent single-file snapshot of the live database to `dest`
/// (which must not already exist) using SQLite `VACUUM INTO`. Safe to call
/// while the app is running — VACUUM INTO reads a consistent snapshot.
pub fn vacuum_into(pool: &Pool<SqliteConnectionManager>, dest: &Path) -> anyhow::Result<()> {
    let conn = pool.get()?;
    conn.execute("VACUUM INTO ?1", [dest.to_string_lossy().as_ref()])?;
    Ok(())
}

pub mod agent_store;
pub mod blob;
pub mod decode;
pub mod finding_store;
pub mod ingest;
pub mod organizer;
pub mod query;
pub mod search;
pub mod ws_frames;

pub use agent_store::{
    AgentMessageRow, AgentNoteRow, AgentSessionRow, AgentStore, AuditActionRow, AuditVerify,
    Engagement, LlmProviderRow, MemoryRow, DEFAULT_ENGAGEMENT_ID,
};
pub use blob::{referenced_blobs, BlobRef, BlobStore};
pub use decode::{decode_http_blob, decoded_body};
pub use finding_store::{FindingFilter, FindingRow, FindingStore};
pub use ingest::{IngestActor, IngestHandle, IngestRecord};
pub use organizer::{NewOrganizerItem, Organizer, OrganizerItem};
pub use query::{
    Endpoint, ExchangeFilter, ExchangeSummary, HistoryQuery, HistoryStore, InterceptRuleRow,
    RatelimitRow, RawRequest, RewriteRuleRow, ScopeRuleRow, SiteMapNode,
};
pub use query::{ParamStat, PathStat, TargetReport};
pub use search::build_fts_query;
pub use ws_frames::{WsDirection, WsFrameRow, WsFrameStore};
