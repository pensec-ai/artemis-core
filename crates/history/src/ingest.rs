//! Single-writer ingest actor. Producers push `IngestRecord`s into a bounded
//! mpsc channel; one background task drains them and writes to SQLite in
//! batches of up to 100 rows or every 50 ms. Funnelling all writes through one
//! task avoids `BUSY` locks under WAL, batches transactions, and the bounded
//! queue provides backpressure (`try_send` → `Full`, caller drops the record).

use crate::blob::{BlobStore, INLINE_THRESHOLD};
use crate::schema::{is_incompatible_schema, migrate};
use anyhow::Result;
use artemis_core::ExchangeId;
use bytes::Bytes;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, Connection, TransactionBehavior};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct IngestRecord {
    pub id: ExchangeId,
    pub ts: OffsetDateTime,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub request_body: Bytes,
    pub status_code: Option<u16>,
    pub response_body: Bytes,
    pub latency_ms: Option<u32>,
    pub tool_source: String,
    /// Wire protocol version: "http/1.1" or "h2".
    pub protocol: String,
    /// Negotiated ALPN string (e.g. `h2`); `None` for plain HTTP.
    pub alpn: Option<String>,
}

impl Default for IngestRecord {
    fn default() -> Self {
        Self {
            id: ExchangeId::new(),
            ts: OffsetDateTime::now_utc(),
            method: String::new(),
            scheme: String::new(),
            host: String::new(),
            port: 0,
            path: String::new(),
            request_body: Bytes::new(),
            status_code: None,
            response_body: Bytes::new(),
            latency_ms: None,
            tool_source: String::new(),
            protocol: "http/1.1".into(),
            alpn: None,
        }
    }
}

#[derive(Clone)]
pub struct IngestHandle {
    tx: mpsc::Sender<IngestRecord>,
}

impl IngestHandle {
    /// Submit a record. Returns Err if the actor is gone (Tauri shutting down).
    // The Err carries the rejected IngestRecord by design (so the caller can retry/inspect it); boxing would churn the public error type.
    #[allow(clippy::result_large_err)]
    pub fn submit(&self, rec: IngestRecord) -> Result<(), mpsc::error::TrySendError<IngestRecord>> {
        self.tx.try_send(rec)
    }
}

/// Migrate the project DB, or — if it is a legacy file whose schema cannot be
/// migrated forward (see [`is_incompatible_schema`]) — move it aside and
/// recreate it empty, then migrate the fresh file. The old database is
/// preserved (renamed, never deleted) so a user can recover it manually.
///
/// A genuinely transient error (locked, disk I/O, out of space) is *not*
/// treated as incompatibility: it propagates so the caller surfaces it rather
/// than discarding a healthy database.
fn migrate_or_quarantine(db_path: &Path) -> Result<()> {
    {
        let conn = Connection::open(db_path)?;
        match migrate(&conn) {
            Ok(()) => return Ok(()),
            Err(e) if is_incompatible_schema(&e) => {
                tracing::error!(
                    error = %e,
                    path = %db_path.display(),
                    "project database schema is incompatible with this build; \
                     moving it aside and starting fresh",
                );
                // Drop the connection before renaming: Windows refuses to
                // rename a file with an open handle.
            }
            Err(e) => return Err(e.into()),
        }
    }
    let backup = quarantine_db(db_path)?;
    tracing::warn!(
        backup = %backup.display(),
        "previous project database preserved; a new empty database was created",
    );
    let conn = Connection::open(db_path)?;
    migrate(&conn)?;
    Ok(())
}

/// Rename an incompatible project DB and its WAL sidecars out of the way,
/// appending a millisecond timestamp so repeated attempts never collide.
/// Returns the path the main file was moved to.
fn quarantine_db(db_path: &Path) -> Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let suffix = format!(".incompatible-{stamp}");
    let backup = append_suffix(db_path, &suffix);
    std::fs::rename(db_path, &backup)?;
    // WAL mode leaves `-wal` / `-shm` sidecars; move them alongside the main
    // file so the backup is self-contained. Best-effort: they may not exist.
    for ext in ["-wal", "-shm"] {
        let side = append_suffix(db_path, ext);
        if side.exists() {
            let _ = std::fs::rename(&side, append_suffix(&backup, ext));
        }
    }
    Ok(backup)
}

/// Append a raw suffix to a path's filename (not an extension replacement):
/// `project.sqlite` + `-wal` → `project.sqlite-wal`.
fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

pub struct IngestActor {
    pool: Pool<SqliteConnectionManager>,
    blobs: Arc<BlobStore>,
    rx: mpsc::Receiver<IngestRecord>,
}

impl IngestActor {
    /// Open / create the project DB at `db_path` and a sibling blob store.
    pub fn open(
        db_path: PathBuf,
        blob_root: PathBuf,
    ) -> Result<(Self, IngestHandle, Pool<SqliteConnectionManager>)> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Migrate on a single standalone connection *before* building the
        // shared pool. If the DB is a legacy file whose schema is incompatible
        // with this build (a migration references a column an old table never
        // had), move it aside and start fresh instead of panicking in the
        // Tauri setup hook. Doing this pre-flight means we hold the only handle
        // to the file, which is required to rename it on Windows.
        migrate_or_quarantine(&db_path)?;

        let manager = SqliteConnectionManager::file(&db_path);
        let pool = Pool::builder().max_size(8).build(manager)?;
        {
            // Idempotent: the pre-flight already migrated the (now healthy) DB,
            // so this only re-applies the per-connection pragmas.
            let conn = pool.get()?;
            migrate(&conn)?;
        }
        let blobs = Arc::new(BlobStore::open(blob_root)?);
        let (tx, rx) = mpsc::channel::<IngestRecord>(10_000);
        Ok((
            Self {
                pool: pool.clone(),
                blobs,
                rx,
            },
            IngestHandle { tx },
            pool,
        ))
    }

    /// Run the actor. Batches inserts every 100 rows or 50 ms.
    ///
    /// Critical: this loop **never exits on flush errors**. A single per-batch
    /// SQLite hiccup must not kill the actor — that would close the channel and
    /// silently stop persisting every future row. Instead we log loudly, drop
    /// the failed batch, and keep going: losing 1-100 rows is recoverable,
    /// losing every future row until restart is not.
    pub async fn run(mut self) -> Result<()> {
        const BATCH_MAX: usize = 100;
        const BATCH_TIME: Duration = Duration::from_millis(50);
        let mut buf: Vec<IngestRecord> = Vec::with_capacity(BATCH_MAX);
        let mut last = Instant::now();

        loop {
            let timeout = BATCH_TIME.saturating_sub(last.elapsed());
            let recv = tokio::time::timeout(timeout, self.rx.recv()).await;
            match recv {
                Ok(Some(rec)) => {
                    buf.push(rec);
                    if buf.len() >= BATCH_MAX {
                        self.try_flush(&mut buf);
                        last = Instant::now();
                    }
                }
                Ok(None) => {
                    // Channel closed (every `IngestHandle` dropped). Final
                    // flush attempt, then exit normally.
                    if !buf.is_empty() {
                        self.try_flush(&mut buf);
                    }
                    return Ok(());
                }
                Err(_) => {
                    if !buf.is_empty() {
                        self.try_flush(&mut buf);
                    }
                    last = Instant::now();
                }
            }
        }
    }

    fn try_flush(&self, buf: &mut Vec<IngestRecord>) {
        let size = buf.len();
        if let Err(e) = self.flush(buf) {
            // The transaction rolls back on drop, but `buf` may still hold the
            // undrained tail; clear it so we don't wedge re-inserting the same
            // doomed records.
            buf.clear();
            tracing::error!(
                error = %e,
                batch_size = size,
                "ingest flush failed; dropping batch and continuing",
            );
        }
    }

    /// Write a batch. A record that fails, by error or panic, is rolled back
    /// and skipped on its own so the rest of the batch is still saved.
    fn flush(&self, buf: &mut Vec<IngestRecord>) -> Result<()> {
        let mut conn = self.pool.get()?;
        // Take the write lock up front: a busy database then fails the batch
        // once rather than timing out again for every record.
        let mut tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for rec in buf.drain(..) {
            let savepoint = tx.savepoint()?;
            let written = catch_unwind(AssertUnwindSafe(|| {
                insert_record(&savepoint, &self.blobs, &rec)
            }));
            match written {
                Ok(Ok(())) => savepoint.commit()?,
                Ok(Err(e)) => {
                    tracing::error!(error = %e, id = %rec.id, "could not record exchange; skipping it")
                }
                Err(_) => {
                    tracing::error!(id = %rec.id, "recording an exchange panicked; skipping it")
                }
            }
        }
        tx.commit()?;
        Ok(())
    }
}

fn insert_record(tx: &Connection, blobs: &BlobStore, rec: &IngestRecord) -> Result<()> {
    let (req_blob, req_inline) = store_body(tx, blobs, &rec.request_body)?;
    let (res_blob, res_inline) = store_body(tx, blobs, &rec.response_body)?;
    tx.execute(
        "INSERT INTO exchanges (
            id, ts, method, scheme, host, port, path,
            request_blob, request_inline, request_size,
            status_code, response_blob, response_inline, response_size,
            latency_ms, tool_source, protocol, alpn
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10,
            ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, ?18
        )",
        params![
            rec.id.to_string(),
            rec.ts
                .format(&time::format_description::well_known::Iso8601::DEFAULT)
                .unwrap_or_default(),
            rec.method,
            rec.scheme,
            rec.host,
            rec.port as i64,
            rec.path,
            req_blob,
            req_inline,
            rec.request_body.len() as i64,
            rec.status_code.map(|s| s as i64),
            res_blob,
            res_inline,
            rec.response_body.len() as i64,
            rec.latency_ms.map(|m| m as i64),
            rec.tool_source,
            rec.protocol,
            rec.alpn,
        ],
    )?;
    let rowid = tx.last_insert_rowid();
    // Populate the trigram FTS index so search can match substrings
    // across host / path / method / request body / response body.
    let req_text = fts_text(&rec.request_body);
    let resp_text = fts_text(&rec.response_body);
    if let Err(e) = tx.execute(
        "INSERT INTO http_fts (rowid, method, host, path, request_text, response_text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![rowid, rec.method, rec.host, rec.path, req_text, resp_text],
    ) {
        tracing::warn!(error = %e, "fts insert failed; search on this row will only match URL");
    }
    Ok(())
}

/// The searchable text of a stored message. Response bodies are decoded first
/// so compressed pages match on the plaintext the user sees. Capped at 128 KB
/// to keep the index bounded.
pub(crate) fn fts_text(raw: &[u8]) -> String {
    const FTS_BODY_CAP: usize = 128 * 1024;
    let decoded = crate::decode::decoded_response(raw, FTS_BODY_CAP);
    String::from_utf8_lossy(&decoded[..decoded.len().min(FTS_BODY_CAP)]).into_owned()
}

/// Returns `(blob hash, inline bytes)`; at most one is set. A blob also gets its
/// `bodies` row, which `exchanges` refers to by foreign key.
fn store_body(
    tx: &Connection,
    blobs: &BlobStore,
    body: &Bytes,
) -> Result<(Option<String>, Option<Vec<u8>>)> {
    if body.is_empty() {
        return Ok((None, None));
    }
    if body.len() <= INLINE_THRESHOLD {
        Ok((None, Some(body.to_vec())))
    } else {
        let r = blobs.put(body)?;
        tx.execute(
            "INSERT OR IGNORE INTO bodies (hash, size, compressed, created_at)
             VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
            params![r.hash, r.size as i64, r.compressed],
        )?;
        Ok((Some(r.hash), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::migrate;
    use rusqlite::Connection;

    #[test]
    fn open_recovers_from_incompatible_legacy_db() {
        // Reproduces the real startup crash: a legacy project DB whose
        // `agent_memory` table predates the `session_id` column, with a
        // `schema_version` rewound so the agent-era migrations re-run. A later
        // `CREATE INDEX ... ON agent_memory(session_id, kind)` then fails with
        // "no such column: session_id". open() must quarantine that file and
        // come up on a fresh, fully-migrated database instead of panicking.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("project.sqlite");

        {
            let conn = Connection::open(&db).unwrap();
            // Minimal ledger + an agent_memory shaped like the old build:
            // no session_id, so the modern index migration cannot apply.
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version (version) VALUES (5);
                 CREATE TABLE agent_memory (id TEXT PRIMARY KEY, note TEXT);",
            )
            .unwrap();
            // Sanity: the legacy file really is unmigratable as-is.
            assert!(
                migrate(&conn).is_err(),
                "legacy schema should not migrate forward"
            );
        }

        // open() should detect the incompatibility, move the file aside, and
        // succeed on a fresh DB.
        let (_actor, _ingest, pool) =
            IngestActor::open(db.clone(), dir.path().join("blobs")).unwrap();

        // The recovered DB is fully migrated: agent_memory now has session_id.
        let conn = pool.get().unwrap();
        let has_session_id: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('agent_memory') WHERE name = 'session_id'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_session_id, 1, "fresh agent_memory must have session_id");

        // The old database was preserved, not deleted.
        let preserved = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains("project.sqlite.incompatible-")
            });
        assert!(
            preserved,
            "incompatible DB must be quarantined, not dropped"
        );
    }

    #[test]
    fn open_succeeds_on_a_fresh_db() {
        let dir = tempfile::tempdir().unwrap();
        let r = IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs"));
        assert!(r.is_ok(), "a fresh DB must open cleanly");
    }
}
