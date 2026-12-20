//! The proxy announces `ExchangeComplete` before its batching ingest writer
//! has flushed the exchange to history. The passive driver must still scan it
//! once the row lands, instead of finding no bytes and silently skipping.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use artemis_core::event::ProxyEvent;
use artemis_core::id::ExchangeId;
use artemis_findings::{Confidence, NewFinding, Severity};
use artemis_history::{
    BlobStore, FindingFilter, FindingStore, HistoryStore, IngestActor, IngestRecord,
};
use artemis_scanner::{ExchangeView, PassiveCheck, PassiveDriver, PassiveRegistry};
use bytes::Bytes;
use tokio::sync::broadcast;

struct AlwaysFires;
impl PassiveCheck for AlwaysFires {
    fn id(&self) -> &'static str {
        "test.always"
    }
    fn severity(&self) -> Severity {
        Severity::Info
    }
    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        vec![NewFinding {
            rule_id: self.id().into(),
            name: "Always fires".into(),
            severity: Severity::Info,
            confidence: Confidence::Certain,
            scheme: ex.scheme.clone(),
            host: ex.host.clone(),
            port: ex.port,
            path: ex.path().to_string(),
            insertion_point: None,
            detail: String::new(),
            evidence: Vec::new(),
            source: "scanner".into(),
        }]
    }
}

#[tokio::test]
async fn scans_an_exchange_whose_history_row_lands_after_complete() {
    let dir = tempfile::tempdir().unwrap();
    let (actor, ingest, pool) =
        IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("blobs")).unwrap();
    tokio::spawn(actor.run());
    let blobs = Arc::new(BlobStore::open(dir.path().join("blobs")).unwrap());
    let history = HistoryStore::new(pool.clone(), blobs);
    let findings = FindingStore::new(pool);

    let mut registry = PassiveRegistry::new();
    registry.register(AlwaysFires);
    let driver = PassiveDriver::new(
        history,
        findings.clone(),
        Arc::new(registry),
        Arc::new(AtomicBool::new(true)),
    );
    let (tx, rx) = broadcast::channel(64);
    tokio::spawn(driver.run(rx));

    let id = ExchangeId::new();
    tx.send(ProxyEvent::ExchangeStart {
        id,
        method: "GET".into(),
        host: "lab.test".into(),
        port: 80,
        path: "/x".into(),
        tls: false,
    })
    .unwrap();
    tx.send(ProxyEvent::ExchangeComplete {
        id,
        status: 200,
        latency_ms: 1,
        request_bytes: 0,
        response_bytes: 0,
    })
    .unwrap();

    // The row arrives well after the event, as with a real batched flush.
    tokio::time::sleep(Duration::from_millis(300)).await;
    ingest
        .submit(IngestRecord {
            id,
            method: "GET".into(),
            scheme: "http".into(),
            host: "lab.test".into(),
            port: 80,
            path: "/x".into(),
            request_body: Bytes::from_static(b"GET /x HTTP/1.1\r\nHost: lab.test\r\n\r\n"),
            status_code: Some(200),
            response_body: Bytes::from_static(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            tool_source: "proxy".into(),
            ..Default::default()
        })
        .unwrap();

    for _ in 0..60 {
        if !findings.list(&FindingFilter::default()).unwrap().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the passive driver never scanned the late-persisted exchange");
}
