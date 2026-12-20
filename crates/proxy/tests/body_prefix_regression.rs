//! Regression tests for the "short POST body lost" bug.
//!
//! Before the fix, when a client coalesced the HTTP head and body into one
//! TCP write (the common case for small POSTs under MTU), the proxy read
//! both into one buffer, forwarded only the head to upstream, and then
//! called `pump_body(client, upstream, Length(N), EMPTY)` — which blocked
//! forever reading N bytes from a socket that had nothing left to send.
//! Upstream saw a head-only request and waited for body bytes that never
//! arrived; the client saw no response; Artemis never emitted
//! `ExchangeComplete` and nothing showed up in the Proxy tab.
//!
//! These tests send a POST with head + body as a single `write_all` call
//! and assert:
//! 1. Upstream receives the full body (not truncated).
//! 2. The client gets a 200 back.
//! 3. The whole exchange finishes inside a tight timeout (no 5-min budget
//!    timeout masking the hang).

use artemis_history::{BlobStore, HistoryStore, IngestActor};
use artemis_proxy::{Interceptor, ProxyConfig, ProxyServer};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{LeafMinter, RootCa};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct Upstream {
    addr: SocketAddr,
    recv: tokio::sync::Mutex<oneshot::Receiver<Vec<u8>>>,
}

/// Accept one connection, read head + Content-Length body, respond 200,
/// then ship the captured bytes down the oneshot. Crucially, this mock
/// waits for the *full* body before replying — so if the proxy drops the
/// body bytes, the read loop hangs and the `timeout` below fires.
async fn spawn_upstream() -> Arc<Upstream> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<Vec<u8>>();

    tokio::spawn(async move {
        let (mut sock, _) = match listener.accept().await {
            Ok(a) => a,
            Err(_) => return,
        };
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        // Read head.
        let head_end = loop {
            let n = match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
        };
        let head = std::str::from_utf8(&buf[..head_end])
            .unwrap_or("")
            .to_string();
        let cl = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.trim().split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        // Read the entire body.
        while buf.len() < head_end + cl {
            let n = match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
        }
        let _ = sock
            .write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Length: 2\r\n\
                  Connection: close\r\n\
                  \r\n\
                  ok",
            )
            .await;
        let _ = sock.shutdown().await;
        let _ = tx.send(buf);
    });

    Arc::new(Upstream {
        addr,
        recv: tokio::sync::Mutex::new(rx),
    })
}

struct Harness {
    proxy_addr: SocketAddr,
    upstream: Arc<Upstream>,
    interceptor: Arc<Interceptor>,
    history: HistoryStore,
    _data_dir: tempfile::TempDir,
}

async fn setup() -> Harness {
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
    let upstream = spawn_upstream().await;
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
        upstream,
        interceptor,
        history,
        _data_dir: data_dir,
    }
}

/// Wait for the ingest actor to flush *any* proxy-sourced row, then return
/// the raw request bytes the history store recorded for it. The actor
/// batches every 50ms so a short poll loop is enough. We don't filter by
/// path here because plain-HTTP requests arrive in absolute form and the
/// path column holds the full `http://host/submit` URL, not `/submit`.
async fn wait_for_logged_request(h: &Harness) -> String {
    use artemis_history::ExchangeFilter;
    for _ in 0..100 {
        let rows = h.history.list(&ExchangeFilter::default()).unwrap();
        if let Some(row) = rows.iter().find(|r| r.tool_source == "proxy") {
            let bytes = h.history.get_request(&row.id).unwrap().unwrap_or_default();
            return String::from_utf8_lossy(&bytes).to_string();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("history never gained a proxy row");
}

/// Send head + body as a single `write_all` so the proxy sees them in one
/// TCP read. This is the scenario that used to hang.
async fn send_coalesced_post(
    proxy_addr: SocketAddr,
    upstream_addr: SocketAddr,
    body: &str,
) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "POST http://{upstream_addr}/submit HTTP/1.1\r\n\
         Host: {upstream_addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n{}",
        body.len(),
        body,
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coalesced_post_body_reaches_upstream_intercept_off() {
    let h = setup().await;
    let body = r#"{"name":"alpha","value":"first item"}"#;
    let proxy_addr = h.proxy_addr;
    let upstream_addr = h.upstream.addr;

    let client =
        tokio::spawn(async move { send_coalesced_post(proxy_addr, upstream_addr, body).await });

    // The whole exchange must complete inside a few seconds — before the
    // fix this used to hang indefinitely until the 5-minute forwarding
    // budget or the Drop test's 2-second read timeout fired.
    let got = tokio::time::timeout(Duration::from_secs(5), client)
        .await
        .expect("proxy hung forwarding a coalesced POST (regression)")
        .expect("client task");

    let got_str = String::from_utf8_lossy(&got).to_string();
    assert!(
        got_str.starts_with("HTTP/1.1 200"),
        "client got: {got_str:?}"
    );

    // Upstream must have seen the full body, not a truncated request.
    let mut rx = h.upstream.recv.lock().await;
    let upstream_bytes = tokio::time::timeout(Duration::from_secs(2), &mut *rx)
        .await
        .expect("upstream never completed")
        .expect("oneshot");
    drop(rx);
    let upstream_str = String::from_utf8_lossy(&upstream_bytes).to_string();
    assert!(
        upstream_str.contains(r#""name":"alpha""#),
        "body didn't reach upstream: {upstream_str:?}",
    );
    assert!(
        upstream_str.contains("Content-Length: 37"),
        "framing got mangled: {upstream_str:?}",
    );

    // And the Proxy tab's Request pane must not be head-only: the ingested
    // row has to include the POST body too. Dropping the pump_body return
    // value on the intercept-off path silently broke this.
    let logged = wait_for_logged_request(&h).await;
    assert!(
        logged.contains(r#""name":"alpha""#),
        "history row missing body: {logged:?}",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coalesced_post_body_reaches_upstream_intercept_on() {
    let h = setup().await;
    h.interceptor.set_enabled(true);
    // With no rules set, the default action is `Intercept`, which would
    // pause the request. For this test we want to exercise the code path
    // that drains the body *and then auto-forwards it*, so flip default
    // to Forward.
    h.interceptor
        .set_default_action(artemis_proxy::InterceptRuleAction::Forward);

    let body = r#"{"name":"beta"}"#;
    let proxy_addr = h.proxy_addr;
    let upstream_addr = h.upstream.addr;
    let client =
        tokio::spawn(async move { send_coalesced_post(proxy_addr, upstream_addr, body).await });

    let got = tokio::time::timeout(Duration::from_secs(5), client)
        .await
        .expect("proxy hung forwarding a coalesced POST with intercept on")
        .expect("client task");
    let got_str = String::from_utf8_lossy(&got).to_string();
    assert!(
        got_str.starts_with("HTTP/1.1 200"),
        "client got: {got_str:?}"
    );

    let mut rx = h.upstream.recv.lock().await;
    let upstream_bytes = tokio::time::timeout(Duration::from_secs(2), &mut *rx)
        .await
        .expect("upstream never completed")
        .expect("oneshot");
    drop(rx);
    let upstream_str = String::from_utf8_lossy(&upstream_bytes).to_string();
    assert!(
        upstream_str.contains(r#""name":"beta""#),
        "body didn't reach upstream: {upstream_str:?}",
    );
    let logged = wait_for_logged_request(&h).await;
    assert!(
        logged.contains(r#""name":"beta""#),
        "history row missing body (intercept-on path): {logged:?}",
    );
}
