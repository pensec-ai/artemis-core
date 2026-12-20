//! JSONL append-only audit log for every bus-dispatched tool call: one line
//! per call, flushed on write, no hash chain. Its record shape is a strict
//! subset of the hash-chained `agent_actions` schema, so a reader of that
//! richer format can parse these files without translation.

use serde::{Deserialize, Serialize};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;

/// What happened on the dispatch. Mirrors [`artemis_capability_bus::ToolError`]
/// collapsed to a stable string tag (so downstream readers don't need to pin
/// the capability-bus error enum version).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Denied,
    RequiresApproval,
    InvalidArgs,
    NotFound,
    Internal,
}

/// One row of the log. Public so downstream readers can deserialise the file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts: String,
    pub id: String,
    pub source: String,
    pub client: String,
    pub tool: String,
    pub args_digest: String,
    pub outcome: Outcome,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub detail: Option<String>,
}

impl AuditRecord {
    /// Convenience constructor filling the derived fields (`ts`, `id`,
    /// `args_digest`). `args` is any `Serialize` the caller used for the
    /// dispatch; we hash its canonical JSON encoding.
    pub fn new<A: Serialize>(
        source: impl Into<String>,
        client: impl Into<String>,
        tool: impl Into<String>,
        args: &A,
        outcome: Outcome,
        duration_ms: u64,
        detail: Option<String>,
    ) -> Self {
        let args_bytes = serde_json::to_vec(args).unwrap_or_default();
        let args_digest = format!("b3:{}", blake3::hash(&args_bytes).to_hex());
        Self {
            ts: now_rfc3339(),
            id: uuid::Uuid::now_v7().to_string(),
            source: source.into(),
            client: client.into(),
            tool: tool.into(),
            args_digest,
            outcome,
            duration_ms,
            detail,
        }
    }
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit io: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit serialise: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Append-only sink. Clone-safe — all clones share the underlying file lock,
/// so you can hand it to multiple drivers.
#[derive(Clone)]
pub struct AuditWriter {
    inner: Arc<Mutex<tokio::fs::File>>,
    path: PathBuf,
}

impl AuditWriter {
    /// Open (creating if necessary) the audit log at `path`.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)
            .await?;
        file.seek(SeekFrom::End(0)).await?;
        Ok(Self {
            inner: Arc::new(Mutex::new(file)),
            path,
        })
    }

    /// Append one record. Writes `{json}\n` as a single `write_all` + flush
    /// under the mutex so interleaved callers can never produce a torn line.
    pub async fn append(&self, rec: &AuditRecord) -> Result<(), AuditError> {
        let mut line = serde_json::to_vec(rec)?;
        line.push(b'\n');
        let mut file = self.inner.lock().await;
        file.write_all(&line).await?;
        file.flush().await?;
        Ok(())
    }

    /// File path, for callers that want to display it in the UI.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn now_rfc3339() -> String {
    // `time` crate is already a workspace dep but we avoid pulling the
    // formatting feature here; a chrono-free RFC3339 formatter costs <20
    // lines and keeps this crate's dep graph minimal.
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs() as i64;
    let millis = d.subsec_millis();
    // Simple Zulu formatter via the libc gmtime equivalent. Rust's std has no
    // gmtime, so we do the civil-time math by hand.
    let (y, mo, d, h, mi, s) = civil_from_unix_seconds(secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, mo, d, h, mi, s, millis
    )
}

/// Convert a unix timestamp (seconds since 1970) into (y, mo, d, h, mi, s)
/// in UTC. Based on Howard Hinnant's `days_from_civil` algorithm.
fn civil_from_unix_seconds(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400) as u32;
    let h = tod / 3600;
    let mi = (tod % 3600) / 60;
    let s = tod % 60;

    // civil_from_days
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mo = if mp < 10 {
        (mp + 3) as u32
    } else {
        (mp - 9) as u32
    };
    let y = if mo <= 2 { y + 1 } else { y };
    (y, mo, d, h, mi, s)
}

#[cfg(test)]
mod civil_time {
    use super::civil_from_unix_seconds;

    #[test]
    fn epoch() {
        assert_eq!(civil_from_unix_seconds(0), (1970, 1, 1, 0, 0, 0));
    }

    #[test]
    fn known_date() {
        // 2024-02-29 12:34:56 UTC = 1709210096
        assert_eq!(
            civil_from_unix_seconds(1709210096),
            (2024, 2, 29, 12, 34, 56)
        );
    }
}
