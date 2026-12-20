//! A real proxy, scripted raw-socket servers, and raw-socket clients.
#![allow(dead_code)]

use artemis_history::{BlobStore, ExchangeFilter, ExchangeSummary, HistoryStore, IngestActor};
use artemis_proxy::{
    InterceptRule, InterceptRuleAction, Interceptor, MatchType, ProxyConfig, ProxyServer,
    RewriteDirection, RewriteRule, RewriteTarget, RuleDirection,
};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{LeafMinter, RootCa};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Conn = Box<dyn Io>;

pub struct Proxy {
    pub addr: SocketAddr,
    pub interceptor: Arc<Interceptor>,
    pub history: HistoryStore,
    _dir: tempfile::TempDir,
}

pub fn include(path_prefix: Option<&str>) -> ScopeRule {
    ScopeRule {
        include: true,
        host_suffix: Some(String::new()),
        host_regex: None,
        path_prefix: path_prefix.map(Into::into),
        https_only: false,
    }
}

impl Proxy {
    pub async fn start() -> Self {
        Self::with_scope(vec![include(None)]).await
    }

    pub async fn with_scope(rules: Vec<ScopeRule>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let root_ca = Arc::new(RootCa::load_or_create(dir.path()).unwrap());
        let scope = CompiledScope::compile(&ScopeConfig { rules }).unwrap();
        let blobs = dir.path().join("blobs");
        let (actor, ingest, pool) =
            IngestActor::open(dir.path().join("p.sqlite"), blobs.clone()).unwrap();
        tokio::spawn(actor.run());
        let (bus, _) = tokio::sync::broadcast::channel(64);
        let interceptor = Arc::new(Interceptor::new(bus));
        let handle = ProxyServer::new(
            ProxyConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
            },
            root_ca.clone(),
            Arc::new(LeafMinter::new(root_ca)),
            Arc::new(ScopeGuard::new(scope)),
            ingest,
            interceptor.clone(),
        )
        .start()
        .await
        .unwrap();
        Self {
            addr: handle.listen,
            interceptor,
            history: HistoryStore::new(pool, Arc::new(BlobStore::open(blobs).unwrap())),
            _dir: dir,
        }
    }

    pub async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// CONNECT to `authority`.
    pub async fn tunnel(&self, authority: &str) -> TcpStream {
        let mut tcp = self.connect().await;
        let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        tcp.write_all(req.as_bytes()).await.unwrap();
        let head = read_head(&mut tcp).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        tcp
    }

    pub async fn tls(
        &self,
        authority: &str,
        name: &str,
        alpn: &[u8],
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = self.tunnel(authority).await;
        let mut cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![alpn.to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(name.to_string()).unwrap(), tcp)
            .await
            .unwrap()
    }

    pub async fn h1_tls(&self, server: SocketAddr) -> Conn {
        Box::new(
            self.tls(&server.to_string(), "127.0.0.1", b"http/1.1")
                .await,
        )
    }

    pub async fn h2(&self, server: SocketAddr) -> h2::client::SendRequest<bytes::Bytes> {
        let tls = self.tls(&server.to_string(), "127.0.0.1", b"h2").await;
        let (send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(conn);
        send.ready().await.unwrap()
    }

    /// Wait for `n` history rows, oldest first.
    pub async fn rows(&self, n: usize) -> Vec<ExchangeSummary> {
        for _ in 0..200 {
            let mut rows = self.history.list(&ExchangeFilter::default()).unwrap();
            if rows.len() >= n {
                rows.sort_by(|a, b| a.id.cmp(&b.id));
                assert_eq!(rows.len(), n, "unexpected extra rows");
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("history never reached {n} rows");
    }

    pub async fn recorded_request(&self) -> Vec<u8> {
        let rows = self.rows(1).await;
        let raw = self.history.get_request(&rows[0].id).unwrap();
        raw.unwrap_or_default().to_vec()
    }

    pub async fn recorded_response(&self) -> Vec<u8> {
        let rows = self.rows(1).await;
        let raw = self.history.get_response(&rows[0].id).unwrap();
        raw.unwrap_or_default().to_vec()
    }

    pub async fn wait_paused(&self, n: usize) {
        for _ in 0..200 {
            if self.interceptor.list().len() == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("queue is {:?}, wanted {n}", self.interceptor.list());
    }

    /// Forward the only paused message as it is.
    pub async fn release(&self) {
        self.wait_paused(1).await;
        let id = uuid::Uuid::parse_str(&self.interceptor.list()[0].id).unwrap();
        self.interceptor
            .forward(artemis_core::ExchangeId(id), None)
            .unwrap();
    }

    pub fn rewrite(
        &self,
        direction: RewriteDirection,
        target: RewriteTarget,
        from: &str,
        to: &str,
    ) {
        self.interceptor
            .set_rewrite_rules(vec![RewriteRule {
                id: 0,
                position: 0,
                enabled: true,
                direction,
                target,
                match_type: MatchType::Literal,
                match_text: from.into(),
                replace_text: to.into(),
                method: None,
                host_glob: None,
                path_glob: None,
                status_min: None,
                status_max: None,
            }])
            .unwrap();
    }

    /// Pause every response and no request.
    pub fn intercept_responses(&self) {
        self.interceptor
            .set_default_action(InterceptRuleAction::Forward);
        self.interceptor.set_rules(vec![InterceptRule {
            action: InterceptRuleAction::Intercept,
            method: None,
            host_contains: None,
            path_contains: None,
            direction: RuleDirection::Response,
            status_min: None,
            status_max: None,
        }]);
        self.interceptor.set_enabled(true);
    }
}

/// Run `handler` for every connection. With `alpn`, connections are TLS.
pub async fn serve<F, Fut>(alpn: Option<&[u8]>, handler: F) -> SocketAddr
where
    F: Fn(Conn) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    serve_on(listener, alpn, handler)
}

pub fn serve_on<F, Fut>(listener: TcpListener, alpn: Option<&[u8]>, handler: F) -> SocketAddr
where
    F: Fn(Conn) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let _ = rustls::crypto::ring::default_provider().install_default();
    let acceptor = alpn.map(|alpn| {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
            )
            .unwrap();
        cfg.alpn_protocols = vec![alpn.to_vec()];
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    });
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (acceptor, handler) = (acceptor.clone(), handler.clone());
            tokio::spawn(async move {
                let conn: Conn = match acceptor {
                    None => Box::new(sock),
                    Some(acceptor) => match acceptor.accept(sock).await {
                        Ok(tls) => Box::new(tls),
                        Err(_) => return,
                    },
                };
                handler(conn).await;
            });
        }
    });
    addr
}

/// Read exactly one message head, a byte at a time so nothing is overread.
/// Empty when the peer closed.
pub async fn read_head<R: AsyncRead + Unpin>(src: &mut R) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(10), src.read_u8())
            .await
            .expect("timed out reading a head")
        {
            Ok(b) => head.push(b),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

pub async fn read_n<R: AsyncRead + Unpin>(src: &mut R, n: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    tokio::time::timeout(Duration::from_secs(20), src.read_exact(&mut out))
        .await
        .expect("timed out reading a body")
        .unwrap();
    out
}

pub async fn read_to_end<R: AsyncRead + Unpin>(src: &mut R) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), src.read_to_end(&mut out))
        .await
        .expect("timed out waiting for the end");
    out
}

pub async fn send<W: AsyncWrite + Unpin>(dst: &mut W, data: impl AsRef<[u8]>) {
    dst.write_all(data.as_ref()).await.unwrap();
    dst.flush().await.unwrap();
}

/// Non-repeating test data.
pub fn noise(len: usize) -> Vec<u8> {
    (0..len as u32 / 4 + 1)
        .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
        .take(len)
        .collect()
}

pub fn chunked(data: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for c in data.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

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
