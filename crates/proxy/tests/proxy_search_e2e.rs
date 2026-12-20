//! End-to-end test for the full proxy → ingest → FTS → search path.
//!
//! Regression test for the reported bug: "I visit example.com, search for a
//! word that clearly appears in the response body, and get zero hits". This
//! test runs a real `ProxyServer` against a local gzipped upstream, sends a
//! CONNECT-less plain-HTTP request through it (so no CA plumbing is needed),
//! waits for the 50 ms ingest flush, and then asserts that a body-term
//! search via `HistoryStore::list` finds the row.

use artemis_core::ProxyEvent;
use artemis_history::{BlobStore, ExchangeFilter, HistoryStore, IngestActor};
use artemis_proxy::{Interceptor, ProxyConfig, ProxyServer};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{LeafMinter, RootCa};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Accept exactly one request, reply with a Content-Encoding: gzip response
/// containing `body` compressed.
async fn spawn_gzip_upstream(body: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut sock, _) = match listener.accept().await {
            Ok(a) => a,
            Err(_) => return,
        };
        // Drain request head
        let mut tmp = [0u8; 4096];
        let mut buf = Vec::with_capacity(2048);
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

        // Gzip-compress the payload.
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(body).unwrap();
        let compressed = enc.finish().unwrap();

        let head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Encoding: gzip\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            compressed.len()
        );
        let _ = sock.write_all(head.as_bytes()).await;
        let _ = sock.write_all(&compressed).await;
        let _ = sock.shutdown().await;
    });

    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_records_gzipped_body_and_search_finds_it() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let data_dir = tempfile::tempdir().unwrap();
    let root_ca = Arc::new(RootCa::load_or_create(data_dir.path()).unwrap());
    let minter = Arc::new(LeafMinter::new(root_ca.clone()));

    // No suffix / regex → matches every host.
    let scope = Arc::new(ScopeGuard::new(
        CompiledScope::compile(&ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: None,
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

    let upstream = spawn_gzip_upstream(
        b"<html><body>the answer is 42; look in the documentation section.</body></html>",
    )
    .await;

    let (bus, _) = tokio::sync::broadcast::channel::<ProxyEvent>(32);
    let interceptor = Arc::new(Interceptor::new(bus));

    let server = ProxyServer::new(
        ProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
        },
        root_ca,
        minter,
        scope,
        ingest,
        interceptor,
    );
    let handle = server.start().await.unwrap();

    // Fire a client request through the proxy in absolute-form (as a browser
    // would for plain-HTTP proxies).
    let mut client = TcpStream::connect(handle.listen).await.unwrap();
    let req = format!(
        "GET http://{upstream}/docs HTTP/1.1\r\n\
         Host: {upstream}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert!(
        String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"),
        "client got: {}",
        String::from_utf8_lossy(&resp),
    );

    // Wait for ingest batch flush.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Regression target: search the captured body for a word inside the
    // gzipped payload. This will fail if decode_http_blob isn't invoked, or
    // the FTS row isn't populated, or the phrase wrap in the query is wrong.
    let mut f = ExchangeFilter {
        search: Some("documentation".into()),
        ..Default::default()
    };
    let hits = history.list(&f).unwrap();
    assert_eq!(
        hits.len(),
        1,
        "body search for 'documentation' should find the row (gzip decode + FTS populate path)"
    );
    // For plain-HTTP proxies the browser sends absolute-form request lines,
    // so the logged `path` is the full URL.
    assert!(hits[0].path.ends_with("/docs"), "path = {:?}", hits[0].path);

    // And a host-field search still works when body search is in play.
    f.search = Some("127.0.0.1".into());
    let hits = history.list(&f).unwrap();
    assert_eq!(hits.len(), 1);
}
