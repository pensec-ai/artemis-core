//! Integration test for the Repeater HTTP `send` path.
//!
//! The WS replay path has `ws_replay.rs`; the plain-HTTP `Repeater::send`
//! path had no coverage. This stands up a loopback `hyper` stub (same
//! pattern as `crates/intruder/tests/attack_loop.rs`), drives a real
//! `Repeater` + `SendEngine` against it, and asserts both the returned
//! response and that the exchange was persisted to history under the
//! `repeater:<id>` tool source.
//!
//! Hermetic: ephemeral loopback port, temp-dir SQLite + blob store, no
//! network egress. `allow_private_targets(true)` is required so the SSRF
//! guard permits `127.0.0.1`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use artemis_history::{BlobStore, ExchangeFilter, HistoryStore, IngestActor};
use artemis_repeater::Repeater;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

/// Loopback echo stub. `GET /ping` → 200 with a known body; anything else
/// → 404. Returns the bound address.
async fn start_test_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let svc = service_fn(handle);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let (status, body) = if req.uri().path() == "/ping" {
        (StatusCode::OK, "pong-from-upstream")
    } else {
        (StatusCode::NOT_FOUND, "nope")
    };
    Ok(Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .header("content-length", body.len().to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

fn allow_all_scope() -> Arc<ScopeGuard> {
    let cfg = ScopeConfig {
        rules: vec![ScopeRule {
            include: true,
            host_suffix: Some(String::new()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }],
    };
    Arc::new(ScopeGuard::new(CompiledScope::compile(&cfg).unwrap()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_returns_response_and_persists_to_history() {
    let addr = start_test_server().await;

    // History: temp SQLite + blob store, ingest actor running in the
    // background, and a HistoryStore over the same pool for the assertion.
    let data_dir = tempfile::tempdir().unwrap();
    let (actor, ingest, pool) = IngestActor::open(
        data_dir.path().join("p.sqlite"),
        data_dir.path().join("blobs"),
    )
    .unwrap();
    let blobs = Arc::new(BlobStore::open(data_dir.path().join("blobs")).unwrap());
    let history = HistoryStore::new(pool, blobs);
    tokio::spawn(actor.run());

    // allow_private_targets so 127.0.0.1 is not blocked by the SSRF guard.
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let repeater = Repeater::new(engine, ingest);

    let raw = Bytes::from(format!(
        "GET /ping HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    ));
    let tab = repeater.create_tab(
        "test tab".into(),
        "http".into(),
        "127.0.0.1".into(),
        addr.port(),
        raw,
    );

    let result = repeater
        .send(tab, None, Duration::from_secs(5))
        .await
        .expect("send should succeed against the loopback stub");

    // Response assertions.
    assert_eq!(result.status, 200, "upstream returned 200");
    assert!(
        result.response.contains("pong-from-upstream"),
        "decoded body should carry the upstream payload, got: {:?}",
        result.response
    );
    assert!(result.response_size > 0);
    assert!(!result.response_truncated);

    // The tab's in-memory history got a row.
    let summary = repeater
        .list_tabs()
        .into_iter()
        .find(|t| t.id == tab.to_string())
        .expect("tab present");
    assert_eq!(summary.history_len, 1, "one send => one tab-history entry");

    // Persistence: wait for the ingest batch flush, then confirm the
    // exchange was recorded in history under the repeater tool source.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rows = history.list(&ExchangeFilter::default()).unwrap();
    let want_source = format!("repeater:{tab}");
    let row = rows
        .iter()
        .find(|r| r.tool_source == want_source)
        .unwrap_or_else(|| {
            panic!("no persisted row with tool_source {want_source}; rows: {rows:?}")
        });
    assert_eq!(
        row.id, result.exchange_id,
        "persisted id matches the send result"
    );
    assert_eq!(row.status_code, Some(200));
    assert_eq!(row.method, "GET");
    assert!(row.path.ends_with("/ping"), "path = {:?}", row.path);
    assert_eq!(row.host, "127.0.0.1");
    assert_eq!(row.port, addr.port());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_to_missing_tab_errors() {
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let data_dir = tempfile::tempdir().unwrap();
    let (actor, ingest, _pool) = IngestActor::open(
        data_dir.path().join("p.sqlite"),
        data_dir.path().join("blobs"),
    )
    .unwrap();
    tokio::spawn(actor.run());
    let repeater = Repeater::new(engine, ingest);

    // A fresh SessionId that was never registered as a tab.
    let ghost = artemis_core::SessionId::new();
    let err = repeater
        .send(ghost, None, Duration::from_secs(1))
        .await
        .expect_err("sending on an unknown tab must error, not panic");
    assert!(
        err.to_string().contains("no such repeater tab"),
        "unexpected error: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tab_detail_keeps_binary_requests_exact() {
    let data_dir = tempfile::tempdir().unwrap();
    let (actor, ingest, _pool) = IngestActor::open(
        data_dir.path().join("p.sqlite"),
        data_dir.path().join("blobs"),
    )
    .unwrap();
    tokio::spawn(actor.run());
    let repeater = Repeater::new(SendEngine::new(allow_all_scope()), ingest);
    let open = |raw: &'static [u8]| {
        let id = repeater.create_tab(
            "t".into(),
            "http".into(),
            "127.0.0.1".into(),
            80,
            Bytes::from_static(raw),
        );
        repeater.get_detail(id).unwrap()
    };

    let binary = open(b"POST / HTTP/1.1\r\n\r\n\xff\x00");
    // base64 of the request above.
    assert_eq!(
        binary.raw_b64.as_deref(),
        Some("UE9TVCAvIEhUVFAvMS4xDQoNCv8A")
    );
    let text = open(b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(text.raw, "GET / HTTP/1.1\r\n\r\n");
    assert_eq!(text.raw_b64, None);

    let order: Vec<_> = repeater.list_tabs().into_iter().map(|t| t.id).collect();
    assert_eq!(order, vec![binary.id, text.id]);
}
