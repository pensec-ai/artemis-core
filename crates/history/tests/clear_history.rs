//! Clearing history must remove the captured bodies from disk, not only the
//! rows that point at them.

use artemis_history::{
    BlobStore, HistoryStore, IngestActor, SqlitePool, WsDirection, WsFrameStore,
};
use bytes::Bytes;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Fixture {
    dir: tempfile::TempDir,
    pool: SqlitePool,
    blobs: Arc<BlobStore>,
    history: HistoryStore,
    frames: WsFrameStore,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("blobs");
    let (_, _, pool) = IngestActor::open(dir.path().join("project.sqlite"), root.clone()).unwrap();
    let blobs = Arc::new(BlobStore::open(root).unwrap());
    Fixture {
        history: HistoryStore::new(pool.clone(), blobs.clone()),
        frames: WsFrameStore::new(pool.clone(), blobs.clone()),
        dir,
        pool,
        blobs,
    }
}

fn insert_exchange(f: &Fixture, id: &str, hash: &str) {
    let conn = f.pool.get().unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO bodies (hash, size, created_at) VALUES (?1, 1, '')",
        [hash],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO exchanges (id, ts, method, scheme, host, port, path, response_blob)
             VALUES (?1, '2024-01-01T00:00:00Z', 'GET', 'http', 'example.com', 80, '/', ?2)",
        [id, hash],
    )
    .unwrap();
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

#[test]
fn clear_removes_frames_and_body_files() {
    let f = fixture();
    let body = f.blobs.put(&Bytes::from(vec![b'a'; 40_000])).unwrap();
    insert_exchange(&f, "one", &body.hash);
    let payload = Bytes::from(vec![b'b'; 40_000]);
    f.frames
        .insert_frame("one", 0, 1, WsDirection::S2c, 1, true, &payload)
        .unwrap();
    let blobs = f.dir.path().join("blobs");
    assert_eq!(files_under(&blobs).len(), 2);

    assert_eq!(f.history.clear_all().unwrap(), 1);

    assert_eq!(f.frames.count("one").unwrap(), 0);
    let left = files_under(&blobs);
    assert!(left.is_empty(), "left on disk: {left:?}");
}

#[test]
fn clear_overwrites_small_bodies_in_the_database() {
    let f = fixture();
    let secret = "captured-secret-value";
    {
        let conn = f.pool.get().unwrap();
        for id in 0..50 {
            conn.execute(
                "INSERT INTO exchanges (id, ts, method, scheme, host, port, path)
                 VALUES (?1, '2024-01-01T00:00:00Z', 'GET', 'http', 'example.com', 80, ?2)",
                [id.to_string(), format!("/{}", secret.repeat(20))],
            )
            .unwrap();
        }
    }
    let on_disk = || {
        files_under(f.dir.path()).iter().any(|p| {
            let bytes = std::fs::read(p).unwrap();
            bytes.windows(secret.len()).any(|w| w == secret.as_bytes())
        })
    };
    assert!(on_disk());
    f.history.clear_all().unwrap();
    assert!(!on_disk());
}
