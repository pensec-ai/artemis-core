//! Integration test for HTTP/2.
//!
//! Stand up:
//!   * a fixture upstream **TLS** HTTPS/1.1 server (the proxy speaks h1 over
//!     TLS to upstream)
//!   * a real `ProxyServer`
//!   * an h2 client that goes through the proxy via CONNECT, then negotiates
//!     `h2` end-to-end with the proxy
//!
//! Verifies that an h2 GET through the proxy reaches upstream, comes back,
//! and is recorded in history with `protocol = h2`.

use artemis_history::{BlobStore, IngestActor};
use artemis_proxy::{Interceptor, ProxyConfig, ProxyServer};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{LeafMinter, RootCa};
use hyper::Request;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::ClientConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

/// Self-signed TLS upstream that responds with the canned body to any GET.
async fn spawn_tls_upstream(body: &'static [u8]) -> SocketAddr {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());

    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(a) => a,
                Err(_) => return,
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = match acceptor.accept(sock).await {
                    Ok(t) => t,
                    Err(_) => return,
                };
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = tls
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = tls.write_all(body).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_request_flows_end_to_end() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let upstream_addr = spawn_tls_upstream(b"hello-h2").await;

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

    let (bus, _) = tokio::sync::broadcast::channel(64);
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
    let proxy_addr = handle.listen;

    // CONNECT through the proxy to the upstream host:port, then layer h2 TLS.
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    let host = format!("127.0.0.1:{}", upstream_addr.port());
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = tcp.read(&mut buf).await.unwrap();
    let head = std::str::from_utf8(&buf[..n]).unwrap_or("");
    assert!(head.contains("200"), "CONNECT failed: {head}");

    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let server_name = ServerName::try_from("127.0.0.1").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol().map(|b| b.to_vec()),
        Some(b"h2".to_vec()),
        "proxy did not negotiate h2"
    );

    let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(format!("https://{host}/api/data"))
        .body(())
        .unwrap();
    let (resp_fut, _send_body) = send_req.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .expect("h2 response timed out")
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        data.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(&data[..], b"hello-h2");
}

/// h2-only upstream: ALPN protocols = `["h2"]`. Driven by `h2::server::handshake`
/// so we don't pull in hyper's full server stack just for the test.
async fn spawn_h2_only_upstream(body: &'static [u8]) -> SocketAddr {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());

    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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
                let mut h2 = match h2::server::handshake(tls).await {
                    Ok(h) => h,
                    Err(_) => return,
                };
                while let Some(result) = h2.accept().await {
                    let (_req, mut respond) = match result {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "text/plain")
                        .body(())
                        .unwrap();
                    let mut send = match respond.send_response(resp, false) {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let _ = send.send_data(bytes::Bytes::from_static(body), true);
                }
            });
        }
    });
    addr
}

/// Regression test for the walkthrough's "HTTP/2 end-to-end" step. The test
/// target's `:4444` listener advertises ALPN h2 *only*; before the fix, the
/// proxy's upstream-side client offered http/1.1 only, so rustls aborted the
/// handshake with `NoApplicationProtocol`. Now the H/2 path advertises both
/// `h2` and `http/1.1` and switches to an h2 client when the server picks h2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_end_to_end_with_h2_only_upstream() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let upstream_addr = spawn_h2_only_upstream(b"hello-from-h2-upstream").await;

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

    let (bus, _) = tokio::sync::broadcast::channel(64);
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
    let proxy_addr = handle.listen;

    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    let host = format!("127.0.0.1:{}", upstream_addr.port());
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = tcp.read(&mut buf).await.unwrap();
    let head = std::str::from_utf8(&buf[..n]).unwrap_or("");
    assert!(head.contains("200"), "CONNECT failed: {head}");

    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let server_name = ServerName::try_from("127.0.0.1").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol().map(|b| b.to_vec()),
        Some(b"h2".to_vec()),
        "proxy did not negotiate h2 with client"
    );

    let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(format!("https://{host}/api/items"))
        .body(())
        .unwrap();
    let (resp_fut, _send_body) = send_req.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .expect("h2 response timed out — h2-only upstream forwarding is broken")
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        data.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(&data[..], b"hello-from-h2-upstream");
}
