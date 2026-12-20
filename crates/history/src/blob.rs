//! Content-addressed body storage: large bodies live on disk as
//! `blobs/ab/cd/<blake3-hash>.zst`, the first four hex chars fanning out into
//! two directory levels so no single directory holds a million entries.
//! Content addressing gives dedup (same body → same file) and integrity (the
//! filename is the hash). Bodies ≤ `INLINE_THRESHOLD` stay inline in SQLite.

use anyhow::{Context, Result};
use bytes::Bytes;
use rusqlite::Connection;
use std::collections::HashSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

/// Threshold for inline storage. Plan: 32–64 KiB inline; bigger goes to CAS.
pub const INLINE_THRESHOLD: usize = 32 * 1024;

/// How long a file may exist before the row that refers to it is committed.
const UNCOMMITTED_GRACE: Duration = Duration::from_secs(60);

/// Stops a file from being reused by [`BlobStore::put`] between the moment
/// [`BlobStore::remove_unreferenced`] checks its age and deletes it. Process
/// wide because several stores are opened on the same directory.
static REUSE_LOCK: Mutex<()> = Mutex::new(());

/// Hashes of every stored body the database refers to.
pub fn referenced_blobs(conn: &Connection) -> rusqlite::Result<HashSet<String>> {
    conn.prepare(
        "SELECT request_blob FROM exchanges WHERE request_blob IS NOT NULL
         UNION SELECT response_blob FROM exchanges WHERE response_blob IS NOT NULL
         UNION SELECT payload_blob FROM ws_frames WHERE payload_blob IS NOT NULL",
    )?
    .query_map([], |r| r.get(0))?
    .collect()
}

#[derive(Debug, Clone)]
pub struct BlobRef {
    pub hash: String,
    pub size: u64,
    pub compressed: bool,
}

/// Content-addressed blob store on disk: `blobs/ab/cd/abcd…ef.zst`.
/// BLAKE3 → zstd compression. Idempotent writes (skip if file exists).
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root).with_context(|| format!("mkdir {root:?}"))?;
        Ok(Self { root })
    }

    /// Where the body with this hash lives. `None` when `hash` is not a BLAKE3
    /// hex digest: hashes can come from an imported database, so they must not
    /// be able to name other files.
    pub fn path_for(&self, hash: &str) -> Option<PathBuf> {
        let valid = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        valid.then(|| {
            self.root
                .join(&hash[..2])
                .join(&hash[2..4])
                .join(format!("{hash}.zst"))
        })
    }

    /// Persist `data`. Returns the BlobRef. If data is below the inline
    /// threshold the caller should keep it inline instead of using this.
    pub fn put(&self, data: &Bytes) -> Result<BlobRef> {
        let hash = blake3::hash(data).to_hex().to_string();
        let path = self.path_for(&hash).context("invalid body hash")?;
        if !mark_in_use(&path) {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let compressed = zstd::stream::encode_all(&data[..], 3)?;
            std::fs::write(&path, &compressed)?;
            mark_in_use(&path);
        }
        Ok(BlobRef {
            hash,
            size: data.len() as u64,
            compressed: true,
        })
    }

    pub fn get(&self, hash: &str) -> Result<Option<Bytes>> {
        let Some(path) = self.path_for(hash).filter(|p| p.exists()) else {
            return Ok(None);
        };
        let compressed = std::fs::read(&path)?;
        let plain = zstd::stream::decode_all(&compressed[..])?;
        Ok(Some(Bytes::from(plain)))
    }

    /// Delete the files not in `live`. `cleared` holds the hashes whose rows
    /// were deleted at `cleared_at`; they go at once unless stored again since.
    /// Other files get a grace period, as their row may not be committed yet.
    /// Returns how many files could not be deleted.
    pub(crate) fn remove_unreferenced(
        &self,
        live: &HashSet<String>,
        cleared: &HashSet<String>,
        cleared_at: SystemTime,
    ) -> Result<usize> {
        let mut failed = 0;
        for a in subdirs(&self.root)? {
            for b in subdirs(&a)? {
                for entry in std::fs::read_dir(&b)? {
                    let path = entry?.path();
                    let Some(hash) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if live.contains(hash) || self.path_for(hash).as_ref() != Some(&path) {
                        continue;
                    }
                    let cutoff = if cleared.contains(hash) {
                        cleared_at
                    } else {
                        cleared_at - UNCOMMITTED_GRACE
                    };
                    if let Err(e) = remove_if_older(&path, cutoff) {
                        tracing::warn!(error = %e, path = %path.display(), "could not delete body");
                        failed += 1;
                    }
                }
            }
        }
        Ok(failed)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Refresh the modification time of a stored body. False if it is not there.
fn mark_in_use(path: &Path) -> bool {
    let _guard = REUSE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    if !path.exists() {
        return false;
    }
    let touched = File::options()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(SystemTime::now()));
    if let Err(e) = touched {
        tracing::warn!(error = %e, path = %path.display(), "could not update body timestamp");
    }
    true
}

fn remove_if_older(path: &Path, cutoff: SystemTime) -> std::io::Result<()> {
    let _guard = REUSE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    if std::fs::metadata(path)?.modified()? < cutoff {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn subdirs(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            out.push(entry.path());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> HashSet<String> {
        HashSet::new()
    }

    #[test]
    fn removal_keeps_live_and_just_stored_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let put = |b: u8| store.put(&Bytes::from(vec![b; 10])).unwrap().hash;
        let (live, cleared, pending, reused) = (put(1), put(2), put(3), put(4));
        let cleared_at = SystemTime::now();
        std::thread::sleep(Duration::from_millis(20));
        put(4);

        store
            .remove_unreferenced(
                &HashSet::from([live.clone()]),
                &HashSet::from([cleared.clone(), reused.clone()]),
                cleared_at,
            )
            .unwrap();

        assert!(store.get(&live).unwrap().is_some());
        assert!(store.get(&cleared).unwrap().is_none());
        assert!(store.get(&pending).unwrap().is_some(), "row may be pending");
        assert!(store.get(&reused).unwrap().is_some(), "stored again since");

        let later = SystemTime::now() + UNCOMMITTED_GRACE * 2;
        store.remove_unreferenced(&set(), &set(), later).unwrap();
        assert!(store.get(&pending).unwrap().is_none(), "orphans expire");
    }

    #[test]
    fn malformed_hashes_name_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        for hash in ["", "a", "../../../../etc/passwd", &"\u{e9}".repeat(32)] {
            assert!(store.get(hash).unwrap().is_none(), "{hash:?}");
        }
    }
}
