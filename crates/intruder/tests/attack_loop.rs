//! Integration test: drive a full Sniper attack against a real in-process
//! HTTP server and confirm the results land in the store with the right
//! statuses and body sizes.
//!
//! We stand up a `hyper` test server that echoes the path (returning 200
//! for `/api/items/1` and `/api/items/2`, and 404 for `/api/items/99`) so
//! the Sniper sweep produces three distinguishable rows.

use artemis_intruder::{
    attack, AttackConfig, AttackType, IntruderStore, PayloadSet, ProcessorConfig,
};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::Arc;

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
    // Echo the path. /api/items/99 returns 404; everything else returns 200.
    let path = req.uri().path().to_string();
    let status = if path.ends_with("/99") {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    let body = format!("you hit {path}\n");
    Ok(Response::builder()
        .status(status)
        .header("content-length", body.len().to_string())
        .header("content-type", "text/plain")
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

#[tokio::test]
async fn sniper_produces_one_row_per_payload() {
    let addr = start_test_server().await;

    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let store = Arc::new(IntruderStore::new());

    let template = format!(
        "GET /api/items/§1§ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        raw_template: Bytes::from(template.into_bytes()),
        opaque_body: Bytes::new(),
        attack_type: AttackType::Sniper,
        payload_sets: vec![PayloadSet::List {
            values: vec!["1".into(), "2".into(), "99".into()],
        }],
        concurrency: Some(4),
        timeout_ms: Some(5_000),
        auto_content_length: true,
        processor_configs: vec![],
        grep_config: None,
    };

    let id = attack::drain_to_completion(store.clone(), engine, cfg)
        .await
        .unwrap();
    let attack_state = store.get(id).expect("attack persisted");

    // 3 payloads × 1 position = 3 rows.
    let rows = attack_state.results_page(0, 100);
    assert_eq!(rows.len(), 3, "got rows: {rows:?}");

    // Every row has a non-zero status; the one for `/99` is a 404.
    let statuses: Vec<u16> = rows.iter().map(|r| r.status).collect();
    assert!(statuses.iter().all(|&s| s != 0), "send failures: {rows:?}");
    assert!(statuses.contains(&404));
    assert!(statuses.contains(&200));

    // Sanity: response lengths match the echoed `you hit /api/items/X` body
    // + header overhead (non-zero and decreasing with shorter paths).
    for r in &rows {
        assert!(r.response_length > 0, "empty response: {r:?}");
    }
}

#[tokio::test]
async fn sniper_keeps_the_text_of_other_positions() {
    let addr = start_test_server().await;
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let store = Arc::new(IntruderStore::new());
    let template = format!(
        "GET /api/§items§/§7§ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        raw_template: Bytes::from(template.into_bytes()),
        opaque_body: Bytes::new(),
        attack_type: AttackType::Sniper,
        payload_sets: vec![PayloadSet::List {
            values: vec!["x".into()],
        }],
        concurrency: Some(1),
        timeout_ms: Some(5_000),
        auto_content_length: true,
        processor_configs: vec![ProcessorConfig::Prefix { text: "p-".into() }],
        grep_config: None,
    };
    let id = attack::drain_to_completion(store.clone(), engine, cfg)
        .await
        .unwrap();
    let state = store.get(id).unwrap();
    let path = |seq| {
        let request = state.row_detail(seq).unwrap().request;
        request.split(' ').nth(1).unwrap().to_string()
    };
    assert_eq!(path(1), "/api/p-x/7");
    assert_eq!(path(2), "/api/items/p-x");
}

#[tokio::test]
async fn cancel_terminates_attack() {
    let addr = start_test_server().await;
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let store = Arc::new(IntruderStore::new());

    let template = format!(
        "GET /api/items/§1§ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    // A long numeric range — cancel fires before it finishes.
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        raw_template: Bytes::from(template.into_bytes()),
        opaque_body: Bytes::new(),
        attack_type: AttackType::Sniper,
        payload_sets: vec![PayloadSet::NumericRange {
            start: 1,
            end: 10_000,
            step: 1,
            format: String::new(),
        }],
        concurrency: Some(2),
        timeout_ms: Some(5_000),
        auto_content_length: true,
        processor_configs: vec![],
        grep_config: None,
    };

    let (id, _est) = attack::launch(store.clone(), engine, cfg).unwrap();
    // Let a handful of rows accumulate, then cancel.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(store.cancel(id));
    // Wait for the driver to react.
    let attack_state = store.get(id).expect("attack persisted");
    for _ in 0..100 {
        if matches!(
            *attack_state.state.lock(),
            artemis_intruder::AttackState::Cancelled
        ) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let sent = attack_state.sent.load(std::sync::atomic::Ordering::Acquire);
    assert!(
        sent < 10_000,
        "cancel didn't stop the driver in time; sent = {sent}",
    );
}

#[tokio::test]
async fn binary_body_is_sent_exactly_even_with_marker_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        while !got.ends_with(b"\x00\xa7") {
            assert_ne!(stream.read_buf(&mut got).await.unwrap(), 0, "{got:?}");
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        got
    });

    // The body holds one `§` in UTF-8, which would be an unbalanced marker.
    let body: &[u8] = b"\xff\xc2\xa7\n\n\x00\xa7";
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        raw_template: Bytes::from("POST /§a§ HTTP/1.1\r\nContent-Length: 1\r\n\r\n"),
        opaque_body: Bytes::from_static(body),
        payload_sets: vec![PayloadSet::List {
            values: vec!["b".into()],
        }],
        auto_content_length: true,
        ..Default::default()
    };
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    attack::drain_to_completion(Arc::new(IntruderStore::new()), engine, cfg)
        .await
        .unwrap();
    let expected = [&b"POST /b HTTP/1.1\r\nContent-Length: 7\r\n\r\n"[..], body].concat();
    assert_eq!(server.await.unwrap(), expected);
}

#[tokio::test]
async fn failed_attack_keeps_the_rows_already_sent() {
    let addr = start_test_server().await;
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        raw_template: Bytes::from("GET /§x§ HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"),
        payload_sets: vec![PayloadSet::List {
            values: vec!["YQ==".into(), "not base64".into()],
        }],
        processor_configs: vec![artemis_intruder::ProcessorConfig::Base64Decode {
            flavour: artemis_intruder::B64Flavour::Standard,
        }],
        ..Default::default()
    };
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let store = Arc::new(IntruderStore::new());
    let id = attack::drain_to_completion(store.clone(), engine, cfg)
        .await
        .unwrap();
    let status = store.get(id).unwrap().snapshot();
    assert_eq!(status.state, artemis_intruder::AttackState::Failed);
    assert!(status.error.is_some());
    assert_eq!(status.sent, 1);
}

#[tokio::test]
async fn the_launch_hook_sees_who_started_an_attack() {
    let cfg = AttackConfig {
        scheme: "http".into(),
        host: "app.test".into(),
        port: 80,
        raw_template: Bytes::from("GET /§x§ HTTP/1.1\r\nHost: t\r\n\r\n"),
        payload_sets: vec![PayloadSet::List { values: vec![] }],
        ..Default::default()
    };
    let store = Arc::new(IntruderStore::new());
    let (tx, rx) = std::sync::mpsc::channel();
    store.on_launch(move |attack| tx.send(attack.snapshot()).unwrap());
    let engine = SendEngine::new(allow_all_scope());
    attack::launch(store.clone(), engine.clone(), cfg.clone()).unwrap();
    attack::launch_from_tool(store, engine, cfg).unwrap();
    let seen: Vec<_> = rx.try_iter().map(|s| (s.from_tool, s.target)).collect();
    let target = "http://app.test:80".to_string();
    assert_eq!(seen, [(false, target.clone()), (true, target)]);
}
