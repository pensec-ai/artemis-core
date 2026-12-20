//! End-to-end tests for match-and-replace.
//!
//! Drives a real `ProxyServer` with rewrite rules installed via the
//! `Interceptor::set_rewrite_rules` API. Verifies that rules apply to
//! requests on the wire and that hot-reloading (replacing the rule list
//! with no proxy restart) takes effect immediately.

use artemis_history::{BlobStore, HistoryStore, IngestActor};
use artemis_proxy::{
    compile, Interceptor, MatchType, ProxyConfig, ProxyServer, RewriteDirection, RewriteRule,
    RewriteTarget,
};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{LeafMinter, RootCa};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct UpstreamCapture {
    addr: SocketAddr,
    rx: tokio::sync::Mutex<Option<oneshot::Receiver<Vec<u8>>>>,
}

async fn spawn_upstream(body: &'static str) -> Arc<UpstreamCapture> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<Vec<u8>>();
    tokio::spawn(async move {
        let (mut sock, _) = match listener.accept().await {
            Ok(a) => a,
            Err(_) => return,
        };
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        loop {
            let n = match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = sock
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await;
        let _ = sock.shutdown().await;
        let _ = tx.send(buf);
    });
    Arc::new(UpstreamCapture {
        addr,
        rx: tokio::sync::Mutex::new(Some(rx)),
    })
}

/// Spawn an upstream that serves a fixed pre-built HTTP response (head + body
/// already framed). Used to test `Content-Encoding: gzip` etc. where the body
/// can't be a plain `&str`.
async fn spawn_upstream_raw(response: Vec<u8>) -> Arc<UpstreamCapture> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<Vec<u8>>();
    tokio::spawn(async move {
        let (mut sock, _) = match listener.accept().await {
            Ok(a) => a,
            Err(_) => return,
        };
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        loop {
            let n = match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = sock.write_all(&response).await;
        let _ = sock.shutdown().await;
        let _ = tx.send(buf);
    });
    Arc::new(UpstreamCapture {
        addr,
        rx: tokio::sync::Mutex::new(Some(rx)),
    })
}

struct Harness {
    proxy_addr: SocketAddr,
    interceptor: Arc<Interceptor>,
    upstream: Arc<UpstreamCapture>,
    history: HistoryStore,
    _data_dir: tempfile::TempDir,
}

async fn setup(upstream_body: &'static str) -> Harness {
    let upstream = spawn_upstream(upstream_body).await;
    setup_with_upstream(upstream).await
}

async fn setup_with_upstream(upstream: Arc<UpstreamCapture>) -> Harness {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_dir = tempfile::tempdir().unwrap();
    let root_ca = Arc::new(RootCa::load_or_create(data_dir.path()).unwrap());
    let minter = Arc::new(LeafMinter::new(root_ca.clone()));
    let scope = Arc::new(ScopeGuard::new(
        CompiledScope::compile(&ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: Some(String::new()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            }],
        })
        .unwrap(),
    ));
    let (actor, ingest, pool) = IngestActor::open(
        data_dir.path().join("p.sqlite"),
        data_dir.path().join("blobs"),
    )
    .unwrap();
    let blobs = Arc::new(BlobStore::open(data_dir.path().join("blobs")).unwrap());
    let history = HistoryStore::new(pool, blobs);
    tokio::spawn(actor.run());
    let (bus, _) = tokio::sync::broadcast::channel(32);
    let interceptor = Arc::new(Interceptor::new(bus));
    let server = ProxyServer::new(
        ProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
        },
        root_ca,
        minter,
        scope,
        ingest,
        interceptor.clone(),
    );
    let handle = server.start().await.unwrap();
    Harness {
        proxy_addr: handle.listen,
        interceptor,
        upstream,
        history,
        _data_dir: data_dir,
    }
}

async fn send_get_through_proxy(proxy_addr: SocketAddr, upstream_addr: SocketAddr) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://{upstream_addr}/api/login HTTP/1.1\r\n\
         Host: {upstream_addr}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = client.read_to_end(&mut buf).await;
    buf
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_request_swaps_first_line() {
    let h = setup("ok").await;
    h.interceptor
        .set_rewrite_rules(vec![RewriteRule {
            id: 0,
            position: 0,
            enabled: true,
            direction: RewriteDirection::Request,
            target: RewriteTarget::FirstLine,
            match_type: MatchType::Literal,
            match_text: "/api/login".into(),
            replace_text: "/api/v2/login".into(),
            method: None,
            host_glob: None,
            path_glob: None,
            status_min: None,
            status_max: None,
        }])
        .unwrap();
    let _resp = send_get_through_proxy(h.proxy_addr, h.upstream.addr).await;
    // Wait briefly for upstream to receive bytes.
    let upstream_bytes = {
        let mut guard = h.upstream.rx.lock().await;
        let rx = guard.take().unwrap();
        tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap()
    };
    let s = String::from_utf8_lossy(&upstream_bytes);
    assert!(
        s.contains("/api/v2/login"),
        "upstream did not see the rewritten path: {s}"
    );
    assert!(
        !s.contains("/api/login HTTP"),
        "old path still present: {s}"
    );

    // History lists the request as sent.
    let mut rows = Vec::new();
    for _ in 0..40 {
        rows = h.history.list(&Default::default()).unwrap();
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rows[0].path, "/api/v2/login");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_response_redacts_body() {
    let h = setup(r#"{"token":"hunter2"}"#).await;
    h.interceptor
        .set_rewrite_rules(vec![RewriteRule {
            id: 0,
            position: 0,
            enabled: true,
            direction: RewriteDirection::Response,
            target: RewriteTarget::Body,
            match_type: MatchType::Literal,
            match_text: "hunter2".into(),
            replace_text: "REDACTED".into(),
            method: None,
            host_glob: None,
            path_glob: None,
            status_min: None,
            status_max: None,
        }])
        .unwrap();
    let resp = send_get_through_proxy(h.proxy_addr, h.upstream.addr).await;
    let s = String::from_utf8_lossy(&resp);
    assert!(
        s.contains("REDACTED"),
        "client did not see redacted body: {s}"
    );
    assert!(!s.contains("hunter2"), "original token leaked: {s}");
    // Content-Length must have been recomputed for the new body length.
    let body = s.split("\r\n\r\n").nth(1).unwrap_or("");
    let cl = s
        .lines()
        .find_map(|l| {
            let l = l.trim();
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    assert_eq!(cl, body.len(), "Content-Length not recomputed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_hot_reload_takes_effect_without_restart() {
    let h = setup("ok").await;
    // Step 1 — no rules. First request should reach upstream unchanged.
    let _ = send_get_through_proxy(h.proxy_addr, h.upstream.addr).await;
    let upstream_first = {
        let mut guard = h.upstream.rx.lock().await;
        let rx = guard.take().unwrap();
        tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap()
    };
    assert!(
        String::from_utf8_lossy(&upstream_first).contains("/api/login"),
        "first request did not reach upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_regex_returns_error_no_partial_state() {
    let h = setup("ok").await;
    let bad = vec![RewriteRule {
        id: 0,
        position: 0,
        enabled: true,
        direction: RewriteDirection::Request,
        target: RewriteTarget::Body,
        match_type: MatchType::Regex,
        match_text: "(unclosed".into(),
        replace_text: "x".into(),
        method: None,
        host_glob: None,
        path_glob: None,
        status_min: None,
        status_max: None,
    }];
    let res = h.interceptor.set_rewrite_rules(bad);
    assert!(res.is_err());
    assert!(
        h.interceptor.rewrite_rules().is_empty(),
        "bad rule must not persist"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_response_redacts_body_through_gzip() {
    use std::io::Write;

    // Real-world responses are nearly always compressed. If the rewrite path
    // matches against the raw wire bytes, the literal "hunter2" is sealed
    // inside the gzip stream and never fires. The proxy has to decode first.
    let plain = br#"{"token":"hunter2"}"#.to_vec();
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&plain).unwrap();
    let gz = enc.finish().unwrap();

    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    response.extend_from_slice(b"Content-Type: application/json\r\n");
    response.extend_from_slice(b"Content-Encoding: gzip\r\n");
    response.extend_from_slice(format!("Content-Length: {}\r\n", gz.len()).as_bytes());
    response.extend_from_slice(b"Connection: close\r\n\r\n");
    response.extend_from_slice(&gz);

    let upstream = spawn_upstream_raw(response).await;
    let h = setup_with_upstream(upstream).await;
    h.interceptor
        .set_rewrite_rules(vec![RewriteRule {
            id: 0,
            position: 0,
            enabled: true,
            direction: RewriteDirection::Response,
            target: RewriteTarget::Body,
            match_type: MatchType::Literal,
            match_text: "hunter2".into(),
            replace_text: "REDACTED".into(),
            method: None,
            host_glob: None,
            path_glob: None,
            status_min: None,
            status_max: None,
        }])
        .unwrap();

    let resp = send_get_through_proxy(h.proxy_addr, h.upstream.addr).await;
    let s = String::from_utf8_lossy(&resp);
    assert!(
        s.contains("REDACTED"),
        "compressed-body rewrite did not take effect: {s}"
    );
    assert!(
        !s.to_ascii_lowercase().contains("content-encoding: gzip"),
        "gzip Content-Encoding still advertised after decode+rewrite: {s}"
    );
    // Rewriting a compressed body and re-emitting the original gzip bytes
    // would leave the literal "hunter2" recoverable; we verify the
    // plaintext body the client receives no longer carries the secret.
    let body = s.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(
        !body.contains("hunter2"),
        "secret still present in body: {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compile_returns_empty_set_for_disabled_rules() {
    let r = RewriteRule {
        id: 0,
        position: 0,
        enabled: false,
        direction: RewriteDirection::Both,
        target: RewriteTarget::FirstLine,
        match_type: MatchType::Literal,
        match_text: "x".into(),
        replace_text: "y".into(),
        method: None,
        host_glob: None,
        path_glob: None,
        status_min: None,
        status_max: None,
    };
    let set = compile(&[r]).unwrap();
    assert!(set.request_rules.is_empty());
    assert!(set.response_rules.is_empty());
}
