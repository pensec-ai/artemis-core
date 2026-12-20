//! Integration tests for WebSocket per-frame capture.
//!
//! Both client and upstream are real `tokio-tungstenite` endpoints so we
//! exercise the actual frame parser in the middle.

use artemis_core::ProxyEvent;
use artemis_history::{BlobStore, ExchangeFilter, HistoryStore, IngestActor, WsFrameStore};
use artemis_proxy::{Interceptor, ProxyConfig, ProxyServer};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{LeafMinter, RootCa};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::Message;

/// Spawn a real ws echo server on loopback.
async fn spawn_echo_ws_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(a) => a,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let ws = match tokio_tungstenite::accept_async(sock).await {
                    Ok(w) => w,
                    Err(_) => return,
                };
                let (mut tx, mut rx) = ws.split();
                while let Some(Ok(msg)) = rx.next().await {
                    if msg.is_close() {
                        let _ = tx.send(msg).await;
                        break;
                    }
                    if tx.send(msg).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

struct Harness {
    proxy_addr: SocketAddr,
    interceptor: Arc<Interceptor>,
    ws_frames: Arc<WsFrameStore>,
    history: HistoryStore,
    rx: tokio::sync::broadcast::Receiver<ProxyEvent>,
    _data_dir: tempfile::TempDir,
}

async fn setup_proxy() -> Harness {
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
    let ws_frames = Arc::new(WsFrameStore::new(pool.clone(), blobs.clone()));
    let history = HistoryStore::new(pool, blobs);
    tokio::spawn(actor.run());
    let (bus, _rx0) = tokio::sync::broadcast::channel(64);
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
    )
    .with_ws_frames(ws_frames.clone());
    let handle = server.start().await.unwrap();
    let rx = handle.events.subscribe();
    Harness {
        proxy_addr: handle.listen,
        interceptor,
        ws_frames,
        history,
        rx,
        _data_dir: data_dir,
    }
}

async fn connect_via_proxy(
    proxy_addr: SocketAddr,
    upstream_addr: SocketAddr,
) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    use tokio::io::AsyncWriteExt as _;
    use tokio::io::{AsyncBufReadExt, BufReader};

    let mut sock = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();

    // Send the upgrade as plain HTTP through the proxy. We craft the head by
    // hand so the proxy sees the absolute-form GET it expects from a browser
    // configured with an HTTP proxy.
    let req = format!(
        "GET http://{upstream_addr}/chat HTTP/1.1\r\n\
         Host: {upstream_addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    // Read the 101 + headers up to CRLFCRLF.
    let mut br = BufReader::new(sock);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let n = br.read_line(&mut line).await.unwrap();
        if n == 0 {
            panic!("eof reading 101 head");
        }
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    assert!(head.contains("101"), "expected 101, got: {head}");
    let sock = br.into_inner();
    tokio_tungstenite::WebSocketStream::from_raw_socket(
        sock,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_text_frame_round_trip_with_capture() {
    let upstream_addr = spawn_echo_ws_upstream().await;
    let mut h = setup_proxy().await;
    let mut ws = connect_via_proxy(h.proxy_addr, upstream_addr).await;

    ws.send(Message::Text("hello world".into())).await.unwrap();
    let echo = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echo, Message::Text("hello world".into()));

    // Wait for events; both an open and at least two frame events
    // (one each direction) should appear.
    let mut saw_open = false;
    let mut saw_frame_c2s = false;
    let mut saw_frame_s2c = false;
    let mut exchange_id: Option<artemis_core::ExchangeId> = None;
    for _ in 0..40 {
        match tokio::time::timeout(Duration::from_millis(100), h.rx.recv()).await {
            Ok(Ok(ev)) => match ev {
                ProxyEvent::WebSocketOpen { id, .. } => {
                    saw_open = true;
                    exchange_id = Some(id);
                }
                ProxyEvent::WebSocketFrame { direction, .. } => match direction {
                    artemis_core::FrameDirection::C2s => saw_frame_c2s = true,
                    artemis_core::FrameDirection::S2c => saw_frame_s2c = true,
                },
                _ => {}
            },
            _ => break,
        }
    }
    assert!(
        saw_open && saw_frame_c2s && saw_frame_s2c,
        "events: open={saw_open} c2s={saw_frame_c2s} s2c={saw_frame_s2c}"
    );

    // Frames persisted in the store.
    let id = exchange_id.unwrap().to_string();
    // Allow ingest a moment.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let frames = h.ws_frames.list_frames(&id, None, 100).unwrap();
    assert!(
        frames.len() >= 2,
        "expected at least 2 frames, got {}",
        frames.len()
    );
    assert!(frames.iter().any(|f| f.direction == "c2s"));
    assert!(frames.iter().any(|f| f.direction == "s2c"));

    let _ = ws.close(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_binary_frame_round_trips_byte_exactly() {
    let upstream_addr = spawn_echo_ws_upstream().await;
    let h = setup_proxy().await;
    let mut ws = connect_via_proxy(h.proxy_addr, upstream_addr).await;
    let payload: Vec<u8> = (0u8..=255u8).collect();
    ws.send(Message::Binary(payload.clone())).await.unwrap();
    let echo = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echo, Message::Binary(payload));
    let _ = ws.close(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_intercept_can_drop_a_frame() {
    let upstream_addr = spawn_echo_ws_upstream().await;
    let h = setup_proxy().await;
    h.interceptor.set_ws_intercept_enabled(true);
    let interceptor = h.interceptor.clone();

    // Background task: poll the pending list and drop the first frame we see.
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dropped2 = dropped.clone();
    tokio::spawn(async move {
        for _ in 0..200 {
            let pending = interceptor.ws_pending_list();
            if let Some(p) = pending.into_iter().next() {
                let id = uuid::Uuid::parse_str(&p.exchange_id)
                    .map(artemis_core::ExchangeId)
                    .unwrap();
                let _ = interceptor.ws_drop(id, p.seq);
                dropped2.store(true, std::sync::atomic::Ordering::SeqCst);
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let mut ws = connect_via_proxy(h.proxy_addr, upstream_addr).await;
    ws.send(Message::Text("dropped".into())).await.unwrap();
    // Should NOT receive an echo because the c2s frame was dropped.
    let res = tokio::time::timeout(Duration::from_millis(500), ws.next()).await;
    assert!(res.is_err(), "expected timeout (no echo) but got: {res:?}");
    assert!(
        dropped.load(std::sync::atomic::Ordering::SeqCst),
        "intercept never fired"
    );
    let _ = ws.close(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_intercept_can_edit_a_frame() {
    let upstream_addr = spawn_echo_ws_upstream().await;
    let h = setup_proxy().await;
    h.interceptor.set_ws_intercept_enabled(true);
    let interceptor = h.interceptor.clone();

    // Edit the first c2s frame, then auto-forward everything else (so the
    // server's echo of "EDITED" can flow back to the client).
    let mut edited_done = false;
    tokio::spawn(async move {
        for _ in 0..400 {
            for p in interceptor.ws_pending_list() {
                let id = uuid::Uuid::parse_str(&p.exchange_id)
                    .map(artemis_core::ExchangeId)
                    .unwrap();
                if !edited_done && p.direction == "c2s" {
                    let _ = interceptor.ws_forward(id, p.seq, Some(Bytes::from_static(b"EDITED")));
                    edited_done = true;
                } else {
                    let _ = interceptor.ws_forward(id, p.seq, None);
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let mut ws = connect_via_proxy(h.proxy_addr, upstream_addr).await;
    ws.send(Message::Text("orig".into())).await.unwrap();
    let echo = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echo, Message::Text("EDITED".into()));
    let _ = ws.close(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_close_frame_propagates() {
    let upstream_addr = spawn_echo_ws_upstream().await;
    let mut h = setup_proxy().await;
    let mut ws = connect_via_proxy(h.proxy_addr, upstream_addr).await;
    ws.send(Message::Text("hi".into())).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    ws.close(None).await.unwrap();
    let mut saw_close = false;
    for _ in 0..50 {
        match tokio::time::timeout(Duration::from_millis(100), h.rx.recv()).await {
            Ok(Ok(ProxyEvent::WebSocketClose { .. })) => {
                saw_close = true;
                break;
            }
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    assert!(saw_close);
}

/// Regression: the WS exchange row used to be inserted into history only
/// after the connection closed, so the Proxy grid stayed empty for the
/// entire lifetime of an open WebSocket — and the row never showed up
/// in the interceptor either, because there was nothing to attach to.
/// The fix submits the upgrade row to history right after the 101
/// handshake completes; this test asserts the row exists while the
/// connection is still live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_upgrade_row_lands_in_history_before_connection_closes() {
    let upstream_addr = spawn_echo_ws_upstream().await;
    let h = setup_proxy().await;
    let mut ws = connect_via_proxy(h.proxy_addr, upstream_addr).await;

    // Drain the server's hello frame so we know the pump is up and running.
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;

    // The connection is still open here — no close frame has been sent.
    // Poll history briefly to absorb the IngestActor's batching delay
    // (up to ~50 ms) without going over the abnormal-close timeout.
    let mut found = false;
    for _ in 0..40 {
        let rows = h
            .history
            .list(&ExchangeFilter::default())
            .unwrap_or_default();
        if rows.iter().any(|r| r.status_code == Some(101)) {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        found,
        "WS upgrade row should be visible in history while the \
         connection is still open"
    );
    let _ = ws.close(None).await;
    let _ = h.rx;
    let _ = h.interceptor;
    let _ = h.ws_frames;
}

/// Regression for `ws://` through CONNECT — Chrome tunnels insecure
/// WebSockets through CONNECT (rather than absolute-form GET) and the
/// inner stream is plain HTTP/1.1, NOT TLS. Before the fix, the proxy
/// unconditionally fed post-CONNECT bytes into rustls, which aborted
/// with "received corrupt message of type InvalidContentType" the
/// moment it saw the first ASCII byte of `GET /ws-echo …`. The fix
/// peeks the first byte and routes plain HTTP back through the
/// existing plain-WS forwarder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_through_connect_tunnel_round_trips() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt as _, BufReader};

    let upstream_addr = spawn_echo_ws_upstream().await;
    let mut h = setup_proxy().await;

    // Connect to the proxy and tunnel ws:// via CONNECT.
    let mut tcp = tokio::net::TcpStream::connect(h.proxy_addr).await.unwrap();
    let host = format!("127.0.0.1:{}", upstream_addr.port());
    let connect_req = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    {
        let mut br = BufReader::new(&mut tcp);
        let mut line = String::new();
        br.read_line(&mut line).await.unwrap();
        assert!(line.contains("200"), "CONNECT failed: {line}");
        loop {
            let mut l = String::new();
            br.read_line(&mut l).await.unwrap();
            if l == "\r\n" {
                break;
            }
        }
    }

    // Now send a plain-HTTP WS upgrade through the tunnel — NOT TLS.
    // This is the exact byte sequence Chrome sends for `ws://` and
    // is what was tripping rustls before the peek branch was added.
    let upgrade_req = format!(
        "GET /chat HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    tcp.write_all(upgrade_req.as_bytes()).await.unwrap();
    {
        let mut br = BufReader::new(&mut tcp);
        let mut first = String::new();
        br.read_line(&mut first).await.unwrap();
        assert!(
            first.contains("101"),
            "expected 101 Switching Protocols (got {first:?}); the proxy is \
             probably still trying to TLS-handshake CONNECTed plain traffic"
        );
        loop {
            let mut l = String::new();
            br.read_line(&mut l).await.unwrap();
            if l == "\r\n" {
                break;
            }
        }
    }
    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        tcp,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;

    ws.send(Message::Text("hello-via-connect".into()))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("ws-via-CONNECT echo timed out")
        .unwrap()
        .unwrap();
    assert_eq!(echoed, Message::Text("hello-via-connect".into()));
    let _ = ws.close(None).await;
    let _ = h.rx.try_recv();
    let _ = h.ws_frames;
}

/// Regression for the walkthrough's WebSocket step closing with code 1006.
/// Before the fix, `forward_h1_tls` had no upgrade-detection branch, so a
/// `wss://` request was routed through `proxy_one_h1_request_tls` — which
/// expects a normal HTTP exchange and falls over once upstream replies with
/// `101 Switching Protocols` and starts speaking WS frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_through_proxy_round_trips_a_text_frame() {
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::ClientConfig;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt as _, BufReader};

    // 1. TLS WebSocket upstream — self-signed cert, ALPN http/1.1, hands
    //    off the established stream to tokio_tungstenite::accept_async.
    let cert = generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(a) => a,
                Err(_) => return,
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(sock).await {
                    Ok(t) => t,
                    Err(_) => return,
                };
                let ws = match tokio_tungstenite::accept_async(tls).await {
                    Ok(w) => w,
                    Err(_) => return,
                };
                let (mut tx, mut rx) = ws.split();
                while let Some(Ok(msg)) = rx.next().await {
                    if msg.is_close() {
                        let _ = tx.send(msg).await;
                        break;
                    }
                    if tx.send(msg).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Real proxy.
    let mut h = setup_proxy().await;

    // 3. Client side: CONNECT through the proxy → TLS → WS upgrade.
    let mut tcp = tokio::net::TcpStream::connect(h.proxy_addr).await.unwrap();
    let host = format!("127.0.0.1:{}", upstream_addr.port());
    let connect_req = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    {
        let mut br = BufReader::new(&mut tcp);
        let mut line = String::new();
        let n = br.read_line(&mut line).await.unwrap();
        assert!(n > 0 && line.contains("200"), "CONNECT failed: {line}");
        // Drain remaining response head lines.
        loop {
            let mut l = String::new();
            br.read_line(&mut l).await.unwrap();
            if l == "\r\n" {
                break;
            }
        }
    }

    // Permissive client TLS — we explicitly opt out of cert validation
    // because the proxy's leaf chains to a fresh in-test root we never
    // installed. ALPN restricted to http/1.1 (matching what browsers do
    // for WebSocket TLS connections).
    #[derive(Debug)]
    struct AcceptAny;
    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
            ]
        }
    }
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let server_name = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();

    let upgrade_req = format!(
        "GET /chat HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    tls.write_all(upgrade_req.as_bytes()).await.unwrap();

    let mut br = BufReader::new(tls);
    let mut first = String::new();
    br.read_line(&mut first).await.unwrap();
    assert!(
        first.contains("101"),
        "expected 101 Switching Protocols, got: {first}"
    );
    loop {
        let mut l = String::new();
        br.read_line(&mut l).await.unwrap();
        if l == "\r\n" {
            break;
        }
    }
    let tls = br.into_inner();
    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        tls,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;

    // 4. Round-trip a text frame.
    ws.send(Message::Text("hello-wss".into())).await.unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("wss frame round-trip timed out — TLS WS forwarder broken")
        .unwrap()
        .unwrap();
    assert_eq!(echoed, Message::Text("hello-wss".into()));
    let _ = ws.close(None).await;
    // Drain proxy events so the assertion above isn't racing the harness.
    let _ = h.rx.try_recv();
    let _ = h.ws_frames; // keep the field referenced
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_client_close_completes_the_handshake() {
    use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};

    let upstream_addr = spawn_echo_ws_upstream().await;
    let h = setup_proxy().await;
    let mut ws = connect_via_proxy(h.proxy_addr, upstream_addr).await;
    ws.close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: "done".into(),
    }))
    .await
    .unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap();
    match reply {
        Some(Ok(Message::Close(Some(frame)))) => assert_eq!(frame.code, CloseCode::Normal),
        other => panic!("expected a close reply, got {other:?}"),
    }
}
