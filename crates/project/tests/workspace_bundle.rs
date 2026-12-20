//! Bundles built from a real project: the history database plus its blob store.

use artemis_history::{BlobStore, HistoryStore, IngestActor};
use artemis_project::{export, import, ExportOptions, ExportSpec, Manifest};
use bytes::Bytes;
use std::path::Path;
use std::sync::Arc;

const BODY_LEN: usize = 100_000;

/// A project with one exchange whose response is stored as a blob, plus one
/// blob nothing refers to. Returns the spec to export it.
fn project(dir: &Path) -> ExportSpec {
    let blobs_dir = dir.join("blobs");
    let (_, _, pool) = IngestActor::open(dir.join("project.sqlite"), blobs_dir.clone()).unwrap();
    let blobs = BlobStore::open(&blobs_dir).unwrap();
    let body = blobs.put(&Bytes::from(vec![b'x'; BODY_LEN])).unwrap();
    blobs.put(&Bytes::from(vec![b'y'; BODY_LEN])).unwrap();
    let conn = pool.get().unwrap();
    conn.execute(
        "INSERT INTO bodies (hash, size, created_at) VALUES (?1, 1, '')",
        [&body.hash],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO exchanges (id, ts, method, scheme, host, port, path, response_blob)
             VALUES ('one', '2024-01-01T00:00:00Z', 'GET', 'http', 'example.com', 80, '/', ?1)",
        [&body.hash],
    )
    .unwrap();
    drop(conn);
    let snapshot = dir.join("snapshot.sqlite");
    artemis_history::vacuum_into(&pool, &snapshot).unwrap();
    std::fs::write(dir.join("artemis.audit.jsonl"), b"{\"tool\":\"x\"}\n").unwrap();
    ExportSpec {
        db_path: snapshot,
        blobs_dir,
        audit_path: Some(dir.join("artemis.audit.jsonl")),
        schema_version: artemis_history::current_schema_version(),
        label: "test".into(),
    }
}

fn round_trip(passphrase: Option<&str>) -> (tempfile::TempDir, Manifest) {
    let src = tempfile::tempdir().unwrap();
    let spec = project(src.path());
    let bundle = src.path().join("out.artemis");
    let opts = ExportOptions {
        include_audit: true,
        passphrase: passphrase.map(str::to_string),
    };
    let manifest = export(&spec, &bundle, &opts).unwrap();
    let dest = tempfile::tempdir().unwrap();
    import(&bundle, &dest.path().join("ws"), passphrase).unwrap();
    (dest, manifest)
}

fn assert_body_resolves(ws: &Path) {
    let (_, _, pool) = IngestActor::open(ws.join("project.sqlite"), ws.join("blobs")).unwrap();
    let blobs = Arc::new(BlobStore::open(ws.join("blobs")).unwrap());
    let body = HistoryStore::new(pool, blobs).get_response("one").unwrap();
    assert_eq!(body.map(|b| b.len()), Some(BODY_LEN));
}

#[test]
fn large_bodies_survive_a_round_trip() {
    let (dest, manifest) = round_trip(None);
    assert_body_resolves(&dest.path().join("ws"));
    assert_eq!(manifest.blob_count, 1, "only referenced blobs are exported");
}

#[test]
fn large_bodies_survive_an_encrypted_round_trip() {
    let (dest, manifest) = round_trip(Some("s3cret"));
    assert!(manifest.encrypted);
    assert_body_resolves(&dest.path().join("ws"));
}

#[test]
fn audit_log_is_imported_where_the_app_reads_it() {
    let (dest, _) = round_trip(None);
    assert_eq!(
        std::fs::read(dest.path().join("ws/artemis.audit.jsonl")).unwrap(),
        b"{\"tool\":\"x\"}\n"
    );
}

#[test]
fn a_bundle_from_a_newer_schema_is_refused() {
    let src = tempfile::tempdir().unwrap();
    let mut spec = project(src.path());
    spec.schema_version += 1;
    let bundle = src.path().join("out.artemis");
    export(&spec, &bundle, &ExportOptions::default()).unwrap();

    let dest = src.path().join("ws");
    let err = import(&bundle, &dest, None).unwrap_err().to_string();
    assert!(err.contains("newer version of Artemis"), "{err}");
    assert!(!dest.exists());
}
