//! The send engine against real sockets that misbehave the way servers do.

use artemis_core::{SessionId, ToolSource};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::{BreakerState, Policy, SendEngine, SendRequest, SendResponse};
use artemis_tls_ca::{LeafMinter, RootCa};
use bytes::Bytes;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(2);

fn rule(include: bool, path_prefix: Option<&str>) -> ScopeRule {
    ScopeRule {
        include,
        host_suffix: None,
        host_regex: None,
        path_prefix: path_prefix.map(str::to_string),
        https_only: false,
    }
}

fn engine_with(rules: Vec<ScopeRule>) -> SendEngine {
    let scope = CompiledScope::compile(&ScopeConfig { rules }).unwrap();
    SendEngine::new(Arc::new(ScopeGuard::new(scope))).allow_private_targets(true)
}

fn engine() -> SendEngine {
    engine_with(vec![rule(true, None)])
}

fn request(scheme: &str, host: &str, port: u16, raw: &str) -> SendRequest {
    SendRequest {
        scheme: scheme.into(),
        host: host.into(),
        port,
        raw: Bytes::copy_from_slice(raw.as_bytes()),
        timeout: TIMEOUT,
        source: ToolSource::Headless,
        session_rule: None,
    }
}

async fn read_head<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut got = Vec::new();
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut b = [0u8; 1024];
        match s.read(&mut b).await {
            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
            _ => break,
        }
    }
    got
}

/// Answer every connection with `parts`, pausing between them, then hold the
/// connection open as a keep-alive server does.
async fn keep_alive_server(parts: Vec<&'static [u8]>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let parts = parts.clone();
            tokio::spawn(async move {
                read_head(&mut s).await;
                for part in parts {
                    s.write_all(part).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    port
}

async fn fetch(method: &str, parts: Vec<&'static [u8]>) -> SendResponse {
    let port = keep_alive_server(parts).await;
    let started = Instant::now();
    let resp = engine()
        .send(request(
            "http",
            "127.0.0.1",
            port,
            &format!("{method} / HTTP/1.1\r\nHost: t\r\n\r\n"),
        ))
        .await
        .unwrap();
    assert!(started.elapsed() < TIMEOUT, "waited for the timeout");
    resp
}

#[tokio::test]
async fn bodiless_responses_return_on_keep_alive() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n";
    assert_eq!(&fetch("HEAD", vec![head]).await.raw[..], head);
    let r = fetch("GET", vec![b"HTTP/1.1 204 No Content\r\n\r\n"]).await;
    assert_eq!(r.status, 204);
    let r = fetch(
        "GET",
        vec![b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n"],
    )
    .await;
    assert_eq!(r.status, 304);
}

#[tokio::test]
async fn chunk_data_that_looks_like_the_end_is_kept() {
    let parts: Vec<&[u8]> = vec![
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"7\r\na0\r\n\r\nb\r\n",
        b"5\r\n0\r\n\r\n\r\n4\r\ntail\r\n0\r\n\r\n",
    ];
    let r = fetch("GET", parts.clone()).await;
    assert_eq!(&r.raw[..], parts.concat());
}

#[tokio::test]
async fn interim_responses_are_skipped() {
    let last = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
    let r = fetch(
        "POST",
        vec![
            b"HTTP/1.1 100 Continue\r\n\r\n",
            b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
            last,
        ],
    )
    .await;
    assert_eq!(r.status, 201);
    assert_eq!(&r.raw[..], last);
}

#[tokio::test]
async fn responses_with_many_headers_are_accepted() {
    let mut wire = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..150 {
        wire.extend_from_slice(format!("X-{i}: 1\r\n").as_bytes());
    }
    wire.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    assert_eq!(fetch("GET", vec![wire.leak()]).await.status, 200);
}

#[tokio::test]
async fn a_stalled_tls_handshake_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let req = SendRequest {
        timeout: Duration::from_millis(300),
        ..request("https", "127.0.0.1", port, "GET / HTTP/1.1\r\n\r\n")
    };
    // Connections queue in the backlog; nothing ever answers the hello.
    let sent = tokio::time::timeout(Duration::from_secs(5), engine().send(req)).await;
    let err = sent.expect("send must give up").unwrap_err();
    assert!(err.to_string().contains("TLS handshake timeout"), "{err}");
}

#[tokio::test]
async fn tls_close_without_close_notify_keeps_the_response() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(RootCa::load_or_create(dir.path()).unwrap());
    let leaf = LeafMinter::new(ca).for_host("localhost").await.unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain.to_vec(), leaf.key.clone_key())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let wire = b"HTTP/1.1 200 OK\r\n\r\nclose-delimited body";
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        read_head(&mut tls).await;
        tls.write_all(wire).await.unwrap();
        tls.flush().await.unwrap();
        // Closing the socket directly skips close_notify.
        let (mut tcp, _) = tls.into_inner();
        tcp.shutdown().await.unwrap();
    });

    let r = engine()
        .send(request(
            "https",
            "127.0.0.1",
            port,
            "GET / HTTP/1.1\r\nHost: t\r\n\r\n",
        ))
        .await
        .unwrap();
    assert_eq!(&r.raw[..], wire);
}

#[tokio::test]
async fn localhost_works_whichever_family_the_server_listens_on() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let Ok(listener) = TcpListener::bind(bind).await else {
            continue; // no IPv6 on this machine
        };
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                read_head(&mut s).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
            }
        });
        let literal = match addr.ip() {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        for host in ["localhost", &literal] {
            let r = engine()
                .send(request("http", host, addr.port(), "GET / HTTP/1.1\r\n\r\n"))
                .await;
            assert_eq!(r.unwrap().status, 204, "{host} on {bind}");
        }
    }
}

#[tokio::test]
async fn server_errors_do_not_open_the_breaker_but_dead_hosts_do() {
    let port = keep_alive_server(vec![
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
    ])
    .await;
    let engine = engine();
    let req = request("http", "127.0.0.1", port, "GET / HTTP/1.1\r\n\r\n");
    for _ in 0..12 {
        assert_eq!(engine.send(req.clone()).await.unwrap().status, 500);
    }

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = SendRequest {
        port: closed.local_addr().unwrap().port(),
        ..req
    };
    drop(closed);
    for _ in 0..5 {
        assert!(engine.send(dead.clone()).await.is_err());
    }
    assert_eq!(
        engine.governor().breaker_state("127.0.0.1"),
        BreakerState::Open
    );
}

#[tokio::test]
async fn intruder_traffic_survives_a_short_outage() {
    // The first two connections are dropped, then the server recovers.
    let seen = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            read_head(&mut s).await;
            if count.fetch_add(1, Ordering::SeqCst) >= 2 {
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
            }
        }
    });
    let engine = engine();
    engine.governor().set_default(Policy {
        breaker_threshold: 2,
        breaker_cooldown: Duration::from_millis(300),
        ..Policy::default()
    });
    let req = SendRequest {
        source: ToolSource::Intruder {
            session: SessionId::new(),
        },
        ..request("http", "127.0.0.1", port, "GET / HTTP/1.1\r\n\r\n")
    };
    for _ in 0..2 {
        assert!(engine.send(req.clone()).await.is_err());
    }
    let manual = SendRequest {
        source: ToolSource::Headless,
        ..req.clone()
    };
    assert!(engine.send(manual).await.is_err(), "breaker is open");
    let sends = (0..5).map(|_| {
        let (engine, req) = (engine.clone(), req.clone());
        tokio::spawn(async move { engine.send(req).await })
    });
    for send in Vec::from_iter(sends) {
        assert_eq!(send.await.unwrap().unwrap().status, 204);
    }
}

#[tokio::test]
async fn excluded_paths_are_refused_however_they_are_written() {
    let port = keep_alive_server(vec![b"HTTP/1.1 204 No Content\r\n\r\n"]).await;
    let engine = engine_with(vec![rule(true, None), rule(false, Some("/admin"))]);
    let many: String = (0..100).map(|i| format!("X-{i}: 1\r\n")).collect();
    for raw in [
        "GET http://127.0.0.1/admin HTTP/1.1\r\n\r\n".to_string(),
        "GET //admin HTTP/1.1\r\n\r\n".into(),
        "GET /%61dmin HTTP/1.1\r\n\r\n".into(),
        "GET /x/../admin HTTP/1.1\r\n\r\n".into(),
        format!("GET /admin HTTP/1.1\r\n{many}\r\n"),
        "GET /admin HTTP/1.1\r\nbad header\r\n\r\n".into(),
        "\r\nGET /admin HTTP/1.1\r\n\r\n".into(),
        "GET\t/admin\tHTTP/1.1\r\n\r\n".into(),
        "GET /x /admin HTTP/1.1\r\n\r\n".into(),
        "GET /admin\r\n\r\n".into(),
        "GET\r\n\r\n".into(),
        String::new(),
    ] {
        let err = engine
            .send(request("http", "127.0.0.1", port, &raw))
            .await
            .expect_err(&raw);
        assert!(err.to_string().contains("out of scope"), "{raw}: {err}");
    }
    let ok = format!("GET /public HTTP/1.1\r\n{many}\r\n");
    assert!(engine
        .send(request("http", "127.0.0.1", port, &ok))
        .await
        .is_ok());
}

#[tokio::test]
async fn in_scope_bytes_reach_the_wire_unchanged() {
    let raw = "GET  /a/../%62//c HTTP/1.1\r\nX : smuggle\r\n\r\n";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut s, _): (TcpStream, _) = listener.accept().await.unwrap();
        let got = read_head(&mut s).await;
        s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        got
    });
    engine()
        .send(request("http", "127.0.0.1", port, raw))
        .await
        .unwrap();
    assert_eq!(server.await.unwrap(), raw.as_bytes());
}
