//! Per-frame storage for WebSocket exchanges.
//!
//! A WebSocket conversation is represented as one parent row in `exchanges`
//! (the upgrade exchange itself), plus a child row in `ws_frames` per frame.
//! Inline-vs-CAS spillover follows the same threshold as HTTP bodies.

use crate::blob::{BlobStore, INLINE_THRESHOLD};
use anyhow::Result;
use bytes::Bytes;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use std::sync::Arc;

/// Direction wrapper. We avoid pulling artemis-core in here so the history
/// crate stays at the bottom of the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    /// Client to server.
    C2s,
    /// Server to client.
    S2c,
}

impl WsDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            WsDirection::C2s => "c2s",
            WsDirection::S2c => "s2c",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WsFrameRow {
    pub seq: i64,
    pub ts: i64,
    pub direction: String,
    pub opcode: u8,
    pub fin: bool,
    pub size: usize,
    /// Inline payload as a (lossy) string for the UI; the canonical bytes are
    /// in the `bytes` field below.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(skip)]
    pub bytes: Option<Bytes>,
}

#[derive(Clone)]
pub struct WsFrameStore {
    pool: Pool<SqliteConnectionManager>,
    blobs: Arc<BlobStore>,
}

impl WsFrameStore {
    pub fn new(pool: Pool<SqliteConnectionManager>, blobs: Arc<BlobStore>) -> Self {
        Self { pool, blobs }
    }

    /// Insert one frame for the given exchange. `seq` must be strictly
    /// increasing per exchange.
    // Each arg is a distinct column of the frame row; a struct would only add indirection at the single call site.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_frame(
        &self,
        exchange_id: &str,
        seq: i64,
        ts_micros: i64,
        direction: WsDirection,
        opcode: u8,
        fin: bool,
        payload: &Bytes,
    ) -> Result<()> {
        let conn = self.pool.get()?;
        let (blob, inline) = if payload.is_empty() {
            (None, None)
        } else if payload.len() <= INLINE_THRESHOLD {
            (None, Some(payload.to_vec()))
        } else {
            let r = self.blobs.put(payload)?;
            (Some(r.hash), None)
        };
        conn.execute(
            "INSERT INTO ws_frames (
                exchange_id, seq, ts, direction, opcode, fin, payload_blob, payload_inline
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                exchange_id,
                seq,
                ts_micros,
                direction.as_str(),
                opcode as i64,
                if fin { 1i64 } else { 0i64 },
                blob,
                inline,
            ],
        )?;
        Ok(())
    }

    /// Read frames for an exchange. `since_seq` paginates: only rows with
    /// `seq > since_seq` are returned.
    pub fn list_frames(
        &self,
        exchange_id: &str,
        since_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<WsFrameRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT seq, ts, direction, opcode, fin, payload_blob, payload_inline
             FROM ws_frames WHERE exchange_id = ?1 AND seq > ?2
             ORDER BY seq ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![exchange_id, since_seq.unwrap_or(-1), limit as i64],
            |r| {
                let seq: i64 = r.get(0)?;
                let ts: i64 = r.get(1)?;
                let direction: String = r.get(2)?;
                let opcode: i64 = r.get(3)?;
                let fin: i64 = r.get(4)?;
                let blob: Option<String> = r.get(5)?;
                let inline: Option<Vec<u8>> = r.get(6)?;
                Ok((seq, ts, direction, opcode as u8, fin != 0, blob, inline))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, ts, direction, opcode, fin, blob, inline) = row?;
            let bytes = match (blob.as_deref(), inline) {
                (Some(hash), _) => self.blobs.get(hash)?,
                (None, Some(b)) => Some(Bytes::from(b)),
                _ => None,
            };
            let size = bytes.as_ref().map(|b| b.len()).unwrap_or(0);
            let preview = bytes.as_ref().map(|b| {
                let take = std::cmp::min(b.len(), 256);
                String::from_utf8_lossy(&b[..take]).to_string()
            });
            out.push(WsFrameRow {
                seq,
                ts,
                direction,
                opcode,
                fin,
                size,
                preview,
                bytes,
            });
        }
        Ok(out)
    }

    /// The complete payload of one frame, or `None` when there is no such frame.
    pub fn payload(&self, exchange_id: &str, seq: i64) -> Result<Option<Bytes>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT payload_blob, payload_inline FROM ws_frames
                 WHERE exchange_id = ?1 AND seq = ?2",
                params![exchange_id, seq],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((Some(hash), _)) => self.blobs.get(&hash),
            Some((None, inline)) => Ok(Some(Bytes::from(inline.unwrap_or_default()))),
        }
    }

    pub fn count(&self, exchange_id: &str) -> Result<i64> {
        let conn = self.pool.get()?;
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM ws_frames WHERE exchange_id = ?1",
            params![exchange_id],
            |r| r.get(0),
        )?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IngestActor;

    fn setup() -> (WsFrameStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let (_actor, _ingest, pool) =
            IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
        let blobs = Arc::new(BlobStore::open(dir.path().join("blobs")).unwrap());
        (WsFrameStore::new(pool, blobs), dir)
    }

    #[test]
    fn round_trip_1000_frames() {
        let (store, _dir) = setup();
        let id = "00000000-0000-0000-0000-000000000001";
        for i in 0..1_000 {
            store
                .insert_frame(
                    id,
                    i,
                    i,
                    if i % 2 == 0 {
                        WsDirection::C2s
                    } else {
                        WsDirection::S2c
                    },
                    1, // text
                    true,
                    &Bytes::from(format!("frame {i}")),
                )
                .unwrap();
        }
        let frames = store.list_frames(id, None, 10_000).unwrap();
        assert_eq!(frames.len(), 1000);
        assert_eq!(frames[0].seq, 0);
        assert_eq!(frames[999].seq, 999);
        assert_eq!(store.count(id).unwrap(), 1000);
    }

    #[test]
    fn pagination_with_since_seq() {
        let (store, _dir) = setup();
        let id = "00000000-0000-0000-0000-000000000002";
        for i in 0..50 {
            store
                .insert_frame(
                    id,
                    i,
                    i,
                    WsDirection::C2s,
                    1,
                    true,
                    &Bytes::from(format!("f{i}")),
                )
                .unwrap();
        }
        let frames = store.list_frames(id, Some(20), 20).unwrap();
        assert_eq!(frames.len(), 20);
        assert_eq!(frames[0].seq, 21);
        assert_eq!(frames[19].seq, 40);
    }

    #[test]
    fn large_frame_spills_to_cas() {
        let (store, _dir) = setup();
        let id = "00000000-0000-0000-0000-000000000003";
        let big = Bytes::from(vec![0xAB; INLINE_THRESHOLD * 2]);
        store
            .insert_frame(id, 1, 1, WsDirection::S2c, 2, true, &big)
            .unwrap();
        let frames = store.list_frames(id, None, 10).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].size, INLINE_THRESHOLD * 2);
        assert!(frames[0].bytes.as_ref().unwrap().iter().all(|&b| b == 0xAB));
        assert_eq!(store.payload(id, 1).unwrap().unwrap(), big);
        assert!(store.payload(id, 2).unwrap().is_none());
    }
}
