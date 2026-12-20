//! End-to-end tests for the plain-HTTP interceptor path.
//!
//! We spin up a tiny in-process HTTP/1.1 upstream, a full ProxyServer, and a
//! real TCP client. The client sends a CONNECT-less `GET http://host/path …`
//! request in absolute form (exactly like a browser configured with an HTTP
//! proxy). The test asserts that with interception ON, the request is held,
//! can be modified, and the modified bytes reach upstream. A second test
//! covers the Drop case.

use artemis_core::ExchangeId;
use artemis_history::{BlobStore, IngestActor};
use artemis_proxy::{Interceptor, ProxyConfig, ProxyServer};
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
    recv: tokio::sync::Mutex<oneshot::Receiver<Vec<u8>>>,
}

/// Accept exactly one HTTP/1.1 request on a loopback port, read head +
/// Content-Length body, reply with a canned 200, then dump the raw request
/// bytes down a oneshot so the test can assert on them.
async fn spawn_upstream() -> Arc<UpstreamCapture> {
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
                // Parse Content-Length if present and drain body.
                let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let head = std::str::from_utf8(&buf[..head_end])
                    .unwrap_or("")
                    .to_string();
                let cl = head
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
                while buf.len() < head_end + cl {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                break;
            }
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

    Arc::new(UpstreamCapture {
        addr,
        recv: tokio::sync::Mutex::new(rx),
    })
}

struct Harness {
    proxy_addr: SocketAddr,
    interceptor: Arc<Interceptor>,
    upstream: Arc<UpstreamCapture>,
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
    let (actor, ingest, _pool) = IngestActor::open(
        data_dir.path().join("p.sqlite"),
        data_dir.path().join("blobs"),
    )
    .unwrap();
    let _blobs = Arc::new(BlobStore::open(data_dir.path().join("blobs")).unwrap());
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
        interceptor,
        upstream,
        _data_dir: data_dir,
    }
}

async fn send_through_proxy(
    proxy_addr: SocketAddr,
    upstream_addr: SocketAddr,
    path: &str,
) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://{upstream_addr}{path} HTTP/1.1\r\n\
         Host: {upstream_addr}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    buf
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interceptor_forwards_modified_request() {
    let h = setup().await;
    h.interceptor.set_enabled(true);

    let proxy_addr = h.proxy_addr;
    let upstream_addr = h.upstream.addr;

    // Fire the client request in the background; it'll block on the proxy
    // until we resolve the pending intercept.
    let client_task =
        tokio::spawn(async move { send_through_proxy(proxy_addr, upstream_addr, "/orig").await });

    // Poll for the request to appear in the interceptor list.
    let mut pending_id: Option<ExchangeId> = None;
    for _ in 0..100 {
        let list = h.interceptor.list();
        if let Some(p) = list.first() {
            pending_id = Some(uuid::Uuid::parse_str(&p.id).map(ExchangeId).unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pid = pending_id.expect("request never hit the interceptor");

    // Verify the raw staged bytes contain the original path.
    let body = h.interceptor.body(pid).expect("body for pending");
    assert!(body.raw.contains("/orig"), "raw = {:?}", body.raw);

    // Swap "/orig" → "/modified" and a fresh User-Agent.
    let modified = body.raw.replace("GET /orig ", "GET /modified ") + "";
    let _modified = modified + "X-Intercepted: yes\r\n";
    // The rewrite happens to the request line that the proxy will send to
    // upstream (origin-form), so we just have to ensure the wire bytes after
    // absolute-form rewrite still produce /modified. Build a well-formed
    // replacement instead of fighting the rewrite:
    let rewritten = format!(
        "GET http://{upstream_addr}/modified HTTP/1.1\r\n\
         Host: {upstream_addr}\r\n\
         Content-Length: 0\r\n\
         X-Intercepted: yes\r\n\
         Connection: close\r\n\r\n"
    );
    h.interceptor
        .forward(pid, Some(bytes::Bytes::from(rewritten)))
        .expect("forward ok");

    // Forwarding the request now ALSO pauses the response by default
    // (the user took the trouble to interactively pause this exchange,
    // so they almost certainly want to see what comes back). Wait for
    // the response to land in the pending list and forward it through
    // unchanged so the client side of the test can complete.
    let resp_id = {
        let mut got = None;
        for _ in 0..100 {
            if let Some(p) = h
                .interceptor
                .list()
                .iter()
                .find(|p| p.direction == "response")
            {
                got = Some(uuid::Uuid::parse_str(&p.id).map(ExchangeId).unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        got.expect("response never paused")
    };
    h.interceptor
        .forward(resp_id, None)
        .expect("forward response");

    // The client should receive the 200 OK from upstream.
    let got = client_task.await.unwrap();
    let got_str = String::from_utf8_lossy(&got).to_string();
    assert!(
        got_str.starts_with("HTTP/1.1 200"),
        "client got: {got_str:?}"
    );

    // Upstream should have received the modified request.
    let mut rx = h.upstream.recv.lock().await;
    let upstream_bytes = match tokio::time::timeout(Duration::from_secs(2), &mut *rx).await {
        Ok(Ok(b)) => b,
        other => panic!("upstream never got the request: {other:?}"),
    };
    let upstream_str = String::from_utf8_lossy(&upstream_bytes).to_string();
    assert!(
        upstream_str.contains("GET /modified HTTP/1.1"),
        "upstream saw: {upstream_str:?}"
    );
    assert!(
        upstream_str.contains("X-Intercepted: yes"),
        "modified header missing: {upstream_str:?}"
    );
    assert!(
        !upstream_str.contains("/orig"),
        "original path leaked to upstream: {upstream_str:?}"
    );
    // Pending list should be empty again.
    assert!(h.interceptor.list().is_empty());

    {
        let _: () = _suppress(&h);
        let _ = ();
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interceptor_drop_returns_504_and_no_upstream_hit() {
    let h = setup().await;
    h.interceptor.set_enabled(true);

    let proxy_addr = h.proxy_addr;
    let upstream_addr = h.upstream.addr;

    let client_task =
        tokio::spawn(
            async move { send_through_proxy(proxy_addr, upstream_addr, "/should-drop").await },
        );

    let mut pid: Option<ExchangeId> = None;
    for _ in 0..100 {
        if let Some(p) = h.interceptor.list().first() {
            pid = Some(uuid::Uuid::parse_str(&p.id).map(ExchangeId).unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pid = pid.expect("request never hit the interceptor");

    h.interceptor.drop_request(pid).unwrap();

    let got = client_task.await.unwrap();
    let got_str = String::from_utf8_lossy(&got).to_string();
    assert!(
        got_str.starts_with("HTTP/1.1 504"),
        "drop should yield 504, got: {got_str:?}"
    );
    // The server is only contacted once a request is released, so the mock is
    // still waiting for its first connection.
    let mut rx = h.upstream.recv.lock().await;
    let contacted = tokio::time::timeout(Duration::from_millis(500), &mut *rx).await;
    assert!(
        contacted.is_err(),
        "upstream was contacted on the drop path: {contacted:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interceptor_off_is_transparent() {
    let h = setup().await;
    // interceptor is off by default.

    let proxy_addr = h.proxy_addr;
    let upstream_addr = h.upstream.addr;
    let got = send_through_proxy(proxy_addr, upstream_addr, "/plain").await;
    let got_str = String::from_utf8_lossy(&got).to_string();
    assert!(got_str.starts_with("HTTP/1.1 200"), "got: {got_str:?}");
    let mut rx = h.upstream.recv.lock().await;
    let upstream_bytes = tokio::time::timeout(Duration::from_secs(2), &mut *rx)
        .await
        .unwrap()
        .unwrap();
    let upstream_str = String::from_utf8_lossy(&upstream_bytes).to_string();
    assert!(
        upstream_str.contains("GET /plain HTTP/1.1"),
        "upstream: {upstream_str:?}"
    );
}

// Workaround so the temp dir lives until the end of the test (the `_data_dir`
// inside Harness holds the guard; we just need to touch it so the compiler
// doesn't drop Harness mid-test in the other tests above).
fn _suppress<T>(_: &T) {}
