//! End-to-end ingest → search. Spins up a real `IngestActor` against an
//! in-memory-ish SQLite (temp-dir-backed WAL), submits a record whose
//! response body is real gzip-compressed HTML, waits for the 50 ms batch
//! flush, and asserts that a free-text search matches content inside the
//! compressed body.
//!
//! This is the regression test for the "search doesn't find body content"
//! bug. The unit tests in `query.rs` seed the FTS table manually; this one
//! exercises the whole pipeline.

use artemis_core::ExchangeId;
use artemis_history::{BlobStore, ExchangeFilter, HistoryStore, IngestActor, IngestRecord};
use bytes::Bytes;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

fn gzip(plain: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(plain).unwrap();
    enc.finish().unwrap()
}

async fn spawn_pipeline() -> (
    artemis_history::IngestHandle,
    HistoryStore,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let (actor, handle, pool) =
        IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
    let blobs = Arc::new(BlobStore::open(dir.path().join("blobs")).unwrap());
    let store = HistoryStore::new(pool, blobs);
    tokio::spawn(actor.run());
    (handle, store, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gzipped_response_body_is_searchable() {
    let (ingest, store, _dir) = spawn_pipeline().await;

    let html = b"<html><body><h1>example domain</h1>\
                 <p>This domain is for use in illustrative examples.\
                 More information... see the <a>documentation</a> link.</p>\
                 </body></html>";
    let compressed = gzip(html);
    let mut wire = Vec::new();
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    wire.extend_from_slice(b"Content-Type: text/html; charset=utf-8\r\n");
    wire.extend_from_slice(b"Content-Encoding: gzip\r\n");
    wire.extend_from_slice(format!("Content-Length: {}\r\n", compressed.len()).as_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&compressed);

    let rec = IngestRecord {
        id: ExchangeId::new(),
        ts: time::OffsetDateTime::now_utc(),
        method: "GET".into(),
        scheme: "https".into(),
        host: "example.com".into(),
        port: 443,
        path: "/".into(),
        request_body: Bytes::from_static(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        status_code: Some(200),
        response_body: Bytes::from(wire),
        latency_ms: Some(12),
        tool_source: "proxy".into(),
        ..Default::default()
    };
    ingest.submit(rec).expect("ingest submit");

    // The actor batches up to 50ms; wait generously.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Sanity: row exists.
    let all = store.list(&ExchangeFilter::default()).unwrap();
    assert_eq!(all.len(), 1, "row was not ingested");

    // Now the actual regression target: a body-text search term.
    let mut f = ExchangeFilter {
        search: Some("documentation".into()),
        ..Default::default()
    };
    let hits = store.list(&f).unwrap();
    assert_eq!(
        hits.len(),
        1,
        "search for 'documentation' should find the gzipped example.com row"
    );

    // A case-variant should match too.
    f.search = Some("DOCUMENTATION".into());
    let hits = store.list(&f).unwrap();
    assert_eq!(hits.len(), 1, "case-insensitive body search failed");

    // A host-only search should still work (regression).
    f.search = Some("example".into());
    let hits = store.list(&f).unwrap();
    assert_eq!(hits.len(), 1);

    // A bogus search should return nothing.
    f.search = Some("zzz-never-appears-zzz".into());
    let hits = store.list(&f).unwrap();
    assert!(hits.is_empty(), "negative search returned: {hits:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_matches_request_body_too() {
    let (ingest, store, _dir) = spawn_pipeline().await;

    let req = b"POST /login HTTP/1.1\r\n\
                Host: example.com\r\n\
                Content-Length: 37\r\n\
                \r\n\
                username=alice&session_token=sekret42";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    let rec = IngestRecord {
        id: ExchangeId::new(),
        ts: time::OffsetDateTime::now_utc(),
        method: "POST".into(),
        scheme: "https".into(),
        host: "example.com".into(),
        port: 443,
        path: "/login".into(),
        request_body: Bytes::from_static(req),
        status_code: Some(200),
        response_body: Bytes::from_static(resp),
        latency_ms: Some(12),
        tool_source: "proxy".into(),
        ..Default::default()
    };
    ingest.submit(rec).expect("submit");
    tokio::time::sleep(Duration::from_millis(250)).await;

    let f = ExchangeFilter {
        search: Some("sekret42".into()),
        ..Default::default()
    };
    let hits = store.list(&f).unwrap();
    assert_eq!(
        hits.len(),
        1,
        "search should match against the request body, too"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_record_does_not_stop_recording() {
    let (ingest, store, _dir) = spawn_pipeline().await;
    let record = |path: &str, response: &'static [u8]| IngestRecord {
        method: "GET".into(),
        scheme: "http".into(),
        host: "example.com".into(),
        port: 80,
        path: path.into(),
        response_body: Bytes::from_static(response),
        ..Default::default()
    };
    let hostile = record(
        "/hostile",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n\
          ffffffffffffffff\r\nx",
    );
    // Same id twice: the second insert fails, in the same batch.
    let duplicate = IngestRecord {
        path: "/duplicate".into(),
        ..hostile.clone()
    };
    ingest.submit(hostile).unwrap();
    ingest.submit(duplicate).unwrap();
    ingest
        .submit(record(
            "/good",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nneed\r\n3\r\nles\r\n0\r\n\r\n",
        ))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    ingest
        .submit(record("/later", b"HTTP/1.1 200 OK\r\n\r\n"))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    let mut paths: Vec<String> = store
        .list(&ExchangeFilter::default())
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect();
    paths.sort();
    assert_eq!(paths, ["/good", "/hostile", "/later"]);

    // Words split across chunks are searchable.
    let hits = store
        .list(&ExchangeFilter {
            search: Some("needles".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
}
