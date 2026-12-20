//! End-to-end tests for response-side interception.
//!
//! Spins up a tiny HTTP/1.1 upstream that serves a configurable status +
//! body, and a real `ProxyServer`. We exercise:
//!
//!   * pause + edit a 200 response
//!   * pause + drop a 500 response
//!   * Content-Length recomputed when an edit changes the body length
//!
//! All tests use plain-HTTP through the proxy (the response interception
//! seam is shared between plain and TLS paths).

use artemis_core::ExchangeId;
use artemis_history::{BlobStore, IngestActor};
use artemis_proxy::{
    InterceptRule, InterceptRuleAction, Interceptor, ProxyConfig, ProxyServer, RuleDirection,
};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{LeafMinter, RootCa};
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_upstream(status: u16, body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(a) => a,
                Err(_) => return,
            };
            let mut buf = Vec::with_capacity(2048);
            let mut tmp = [0u8; 2048];
            // Read until end of head.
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
            let reason = match status {
                200 => "OK",
                500 => "Server Error",
                _ => "Unknown",
            };
            let _ = sock
                .write_all(
                    format!(
                        "HTTP/1.1 {status} {reason}\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
            let _ = sock.shutdown().await;
        }
    });
    addr
}

struct Harness {
    proxy_addr: SocketAddr,
    interceptor: Arc<Interceptor>,
    _data_dir: tempfile::TempDir,
}

async fn setup(upstream_status: u16, upstream_body: &'static str) -> (Harness, SocketAddr) {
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
    let (actor, ingest, _pool) = IngestActor::open(
        data_dir.path().join("p.sqlite"),
        data_dir.path().join("blobs"),
    )
    .unwrap();
    let _blobs = Arc::new(BlobStore::open(data_dir.path().join("blobs")).unwrap());
    tokio::spawn(actor.run());

    let upstream = spawn_upstream(upstream_status, upstream_body).await;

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
    (
        Harness {
            proxy_addr: handle.listen,
            interceptor,
            _data_dir: data_dir,
        },
        upstream,
    )
}

async fn send_through_proxy(proxy_addr: SocketAddr, upstream_addr: SocketAddr) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://{upstream_addr}/api/users HTTP/1.1\r\n\
         Host: {upstream_addr}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = client.read_to_end(&mut buf).await;
    buf
}

fn response_intercept_rule() -> Vec<InterceptRule> {
    vec![InterceptRule {
        action: InterceptRuleAction::Intercept,
        method: None,
        host_contains: None,
        path_contains: None,
        direction: RuleDirection::Response,
        status_min: None,
        status_max: None,
    }]
}

async fn wait_for_response_pending(interceptor: &Interceptor) -> ExchangeId {
    for _ in 0..100 {
        let list = interceptor.list();
        if let Some(p) = list.iter().find(|p| p.direction == "response") {
            return uuid::Uuid::parse_str(&p.id).map(ExchangeId).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("response never hit the interceptor");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_intercept_can_pause_edit_forward_with_recomputed_content_length() {
    let (h, upstream_addr) = setup(200, "hello").await;
    h.interceptor.set_enabled(true);
    h.interceptor
        .set_default_action(InterceptRuleAction::Forward);
    h.interceptor.set_rules(response_intercept_rule());

    let proxy_addr = h.proxy_addr;
    let client_task =
        tokio::spawn(async move { send_through_proxy(proxy_addr, upstream_addr).await });

    let pid = wait_for_response_pending(&h.interceptor).await;
    let body = h.interceptor.body(pid).unwrap();
    assert_eq!(body.direction, "response");
    assert_eq!(body.status, Some(200));
    assert!(body.raw.contains("hello"));

    // Edit: replace body "hello" (5 bytes) with "edited!!" (8 bytes). The
    // rewrite path will recompute Content-Length to match.
    let edited = body.raw.replace("hello", "edited!!");
    h.interceptor
        .forward(pid, Some(Bytes::from(edited.into_bytes())))
        .unwrap();

    let raw = client_task.await.unwrap();
    let raw = String::from_utf8_lossy(&raw);
    assert!(raw.contains("edited!!"), "client raw: {raw}");
    assert!(
        raw.contains("Content-Length: 8"),
        "Content-Length not recomputed: {raw}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_intercept_drop_closes_client() {
    let (h, upstream_addr) = setup(500, "boom").await;
    h.interceptor.set_enabled(true);
    h.interceptor
        .set_default_action(InterceptRuleAction::Forward);
    h.interceptor.set_rules(response_intercept_rule());

    let proxy_addr = h.proxy_addr;
    let client_task =
        tokio::spawn(async move { send_through_proxy(proxy_addr, upstream_addr).await });

    let pid = wait_for_response_pending(&h.interceptor).await;
    h.interceptor.drop_pending(pid).unwrap();

    let raw = client_task.await.unwrap();
    // Drop on response: the client connection is shut down without a response
    // body. The buffer should be empty (or at most a partial head).
    assert!(
        raw.is_empty() || !raw.windows(4).any(|w| w == b"\r\n\r\n"),
        "expected closed client, got {} bytes: {:?}",
        raw.len(),
        String::from_utf8_lossy(&raw)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_intercept_off_lets_response_through_unchanged() {
    let (h, upstream_addr) = setup(200, "untouched").await;
    // Default rules: no response-direction rule → no pause.
    h.interceptor.set_enabled(true);
    h.interceptor
        .set_default_action(InterceptRuleAction::Forward);

    let proxy_addr = h.proxy_addr;
    let raw = send_through_proxy(proxy_addr, upstream_addr).await;
    let s = String::from_utf8_lossy(&raw);
    assert!(s.contains("untouched"), "raw = {s}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_rule_with_status_range_only_pauses_5xx() {
    let (h, upstream_addr) = setup(200, "ok").await;
    h.interceptor.set_enabled(true);
    h.interceptor
        .set_default_action(InterceptRuleAction::Forward);
    let mut rules = response_intercept_rule();
    rules[0].status_min = Some(500);
    rules[0].status_max = Some(599);
    h.interceptor.set_rules(rules);

    // 200 should pass straight through — no pending entry.
    let proxy_addr = h.proxy_addr;
    let raw = send_through_proxy(proxy_addr, upstream_addr).await;
    let s = String::from_utf8_lossy(&raw);
    assert!(s.contains("ok"));
    assert!(h.interceptor.list().is_empty());
}

/// Default behaviour expected by users coming from Burp / Charles: if I
/// took the trouble to interactively intercept the request, I want the
/// response paused too. Without this, the user has to also write a
/// response-side rule that targets every URL they care about — which
/// nobody actually does, so the default looks like "the response just
/// streams past me".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_a_paused_request_pauses_its_response_by_default() {
    let (h, upstream_addr) = setup(200, "post-edit").await;
    h.interceptor.set_enabled(true);
    // Default intercept on requests, no rules at all — i.e. the empty
    // rule list a brand-new project has.
    h.interceptor
        .set_default_action(InterceptRuleAction::Intercept);

    let proxy_addr = h.proxy_addr;
    let client_task =
        tokio::spawn(async move { send_through_proxy(proxy_addr, upstream_addr).await });

    // Wait for the request to land in the pending list, then forward it
    // unchanged. The response should now show up as a paused entry —
    // even though we never set any response-direction rule.
    let req_id = {
        let mut got = None;
        for _ in 0..100 {
            if let Some(p) = h
                .interceptor
                .list()
                .iter()
                .find(|p| p.direction == "request")
            {
                got = Some(uuid::Uuid::parse_str(&p.id).map(ExchangeId).unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        got.expect("request never paused")
    };
    h.interceptor.forward(req_id, None).unwrap();

    let resp_id = wait_for_response_pending(&h.interceptor).await;
    assert_eq!(
        resp_id, req_id,
        "follow-up should reuse the same exchange id"
    );
    h.interceptor.forward(resp_id, None).unwrap();

    let raw = client_task.await.unwrap();
    assert!(
        String::from_utf8_lossy(&raw).contains("post-edit"),
        "client never received body: {raw:?}",
        raw = String::from_utf8_lossy(&raw)
    );
}

/// The follow-up flag must NOT trigger when the request was auto-forwarded
/// by a rule (or by being out-of-scope of an Intercept default). Otherwise
/// every passing request would pause the response and the global toggle
/// would be a "freeze the world" button.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_forwarded_request_does_not_pause_its_response() {
    let (h, upstream_addr) = setup(200, "auto").await;
    h.interceptor.set_enabled(true);
    // Default Forward → request flows through without ever pausing.
    h.interceptor
        .set_default_action(InterceptRuleAction::Forward);

    let proxy_addr = h.proxy_addr;
    let raw = send_through_proxy(proxy_addr, upstream_addr).await;
    let s = String::from_utf8_lossy(&raw);
    assert!(s.contains("auto"), "raw: {s}");
    assert!(
        h.interceptor.list().is_empty(),
        "response should not have paused: {:?}",
        h.interceptor.list()
    );
}

/// Dropping a paused request must clear the follow-up flag, otherwise
/// the next exchange that happens to reuse the same id (rare in
/// practice with UUIDv7, but cheap to guard against) would unexpectedly
/// pause its response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_a_paused_request_clears_follow_up_flag() {
    let (h, upstream_addr) = setup(200, "noop").await;
    h.interceptor.set_enabled(true);
    h.interceptor
        .set_default_action(InterceptRuleAction::Intercept);

    let proxy_addr = h.proxy_addr;
    let _client_task =
        tokio::spawn(async move { send_through_proxy(proxy_addr, upstream_addr).await });

    let req_id = {
        let mut got = None;
        for _ in 0..100 {
            if let Some(p) = h
                .interceptor
                .list()
                .iter()
                .find(|p| p.direction == "request")
            {
                got = Some(uuid::Uuid::parse_str(&p.id).map(ExchangeId).unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        got.expect("request never paused")
    };
    h.interceptor.drop_pending(req_id).unwrap();

    // Brief settle so any spurious response stage call would be visible.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        h.interceptor.list().is_empty(),
        "no response should be pending after a dropped request: {:?}",
        h.interceptor.list()
    );
}
