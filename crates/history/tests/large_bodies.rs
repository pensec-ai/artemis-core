//! Exchanges whose bodies are stored as files must still be recorded.

use artemis_core::ExchangeId;
use artemis_history::{BlobStore, HistoryStore, IngestActor, IngestRecord};
use bytes::Bytes;
use std::sync::Arc;

#[tokio::test]
async fn an_exchange_with_a_large_body_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("blobs");
    let (actor, ingest, pool) =
        IngestActor::open(dir.path().join("project.sqlite"), root.clone()).unwrap();
    let id = ExchangeId::new();
    let response = Bytes::from(vec![b'x'; 100_000]);
    ingest
        .submit(IngestRecord {
            id,
            ts: time::OffsetDateTime::now_utc(),
            method: "GET".into(),
            scheme: "http".into(),
            host: "example.com".into(),
            port: 80,
            path: "/".into(),
            request_body: Bytes::from_static(b"GET / HTTP/1.1\r\n\r\n"),
            status_code: Some(200),
            response_body: response.clone(),
            latency_ms: Some(1),
            tool_source: "proxy".into(),
            protocol: "http/1.1".into(),
            alpn: None,
        })
        .unwrap();
    drop(ingest);
    actor.run().await.unwrap();

    let history = HistoryStore::new(pool, Arc::new(BlobStore::open(root).unwrap()));
    assert_eq!(
        history.get_response(&id.to_string()).unwrap(),
        Some(response)
    );
}
