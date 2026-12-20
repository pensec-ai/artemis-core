//! Shared HTTP client used by Repeater, Intruder, and Scanner — deliberately
//! *not* the proxy pipeline. Routing Repeater traffic through the proxy would
//! create reentrancy/tagging hazards (plugins would see Repeater traffic as
//! proxy traffic), so this engine opens its own raw TCP/TLS connections for
//! byte-exact replay.

pub mod limiter;
mod response;
pub mod ssrf;
pub use limiter::{BreakerState, HostGovernor, HostSnapshot, Policy};

/// Hard ceiling on a single response read, so an in-scope target cannot stream
/// unbounded data into memory (DoS). 32 MiB is well above any realistic HTTP
/// response a test tool needs to inspect.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

use anyhow::{anyhow, Result};
use artemis_core::ToolSource;
use artemis_scope::ScopeGuard;
use async_trait::async_trait;
use bytes::Bytes;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct SendRequest {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Full byte-exact request (start-line + CRLF headers + CRLFCRLF + body).
    pub raw: Bytes,
    pub timeout: Duration,
    pub source: ToolSource,
    /// Session-handling rule to apply. `None` lets the attached
    /// [`SessionHooks`] pick the rule bound to `source` for this host and path;
    /// with no matching rule the request goes out byte-exact.
    pub session_rule: Option<Uuid>,
}

/// Session-handling hooks consulted by [`SendEngine`] at the egress point.
/// Implemented by the `artemis-sessions` crate's `SessionManager`; defined
/// here so the engine depends only on the trait (no cycle with sessions).
#[async_trait]
pub trait SessionHooks: Send + Sync {
    /// The rule bound to `source` whose scope covers `host` and `path`.
    fn resolve(&self, source: &ToolSource, host: &str, path: &str) -> Option<Uuid>;
    /// Inject the rule's cookie jar (and any bound headers) into `req.raw`
    /// before it is sent.
    fn decorate(&self, rule: Uuid, source: &ToolSource, req: &mut SendRequest);
    /// Harvest `Set-Cookie` from `host`'s response into the rule's jar.
    fn observe(&self, rule: Uuid, host: &str, resp: &SendResponse);
    /// Does this response indicate the session is logged out?
    fn is_logged_out(&self, rule: Uuid, resp: &SendResponse) -> bool;
    /// Does the rule have a login macro that has not yet filled its jar?
    fn needs_login(&self, rule: Uuid) -> bool;
    /// How many times the rule's login macro has run. Read before sending and
    /// passed to [`login`](Self::login), so concurrent requests that all find
    /// themselves logged out share one login.
    fn login_count(&self, rule: Uuid) -> u64;
    /// Run the rule's login macro unless another request already did since
    /// `seen`. Returns whether the session was refreshed.
    async fn login(&self, rule: Uuid, seen: u64, engine: &SendEngine) -> bool;
}

#[derive(Debug, Clone)]
pub struct SendResponse {
    pub status: u16,
    pub raw: Bytes,
    pub latency_ms: u32,
}

#[derive(Clone)]
pub struct SendEngine {
    scope: Arc<ScopeGuard>,
    tls_config: Arc<ClientConfig>,
    /// Per-host rate / concurrency / breaker governor. Shared, so
    /// every clone of the engine throttles against the same per-host state.
    governor: Arc<HostGovernor>,
    /// Optional session-handling hooks. `None` leaves traffic
    /// byte-exact.
    sessions: Option<Arc<dyn SessionHooks>>,
    /// When false (default), targets that resolve to internal/loopback/
    /// link-local addresses are refused (SSRF guard). Operators testing
    /// localhost or an internal range opt in explicitly. Shared, so a change
    /// reaches every clone of the engine.
    allow_private_targets: Arc<AtomicBool>,
}

impl SendEngine {
    pub fn new(scope: Arc<ScopeGuard>) -> Self {
        Self {
            scope,
            tls_config: insecure_tls_client_config(),
            governor: Arc::new(HostGovernor::default()),
            sessions: None,
            allow_private_targets: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Attach session-handling hooks (consumed from the sessions crate).
    pub fn with_sessions(mut self, hooks: Arc<dyn SessionHooks>) -> Self {
        self.sessions = Some(hooks);
        self
    }

    /// This engine without session handling, sharing scope and limits. Login
    /// macros use it so their own traffic is never decorated or retried.
    pub fn without_sessions(&self) -> Self {
        Self {
            sessions: None,
            ..self.clone()
        }
    }

    /// Permit connections to internal/loopback/link-local addresses. Off by
    /// default; enable only for authorised internal-network testing.
    pub fn allow_private_targets(self, allow: bool) -> Self {
        self.set_private_targets_allowed(allow);
        self
    }

    /// Change the internal-target policy for this engine and all its clones.
    pub fn set_private_targets_allowed(&self, allow: bool) {
        self.allow_private_targets.store(allow, Ordering::Relaxed);
    }

    /// Whether internal/private targets are currently permitted.
    pub fn private_targets_allowed(&self) -> bool {
        self.allow_private_targets.load(Ordering::Relaxed)
    }

    /// The shared per-host governor, for `ratelimit.set` and breaker-state UI.
    pub fn governor(&self) -> &Arc<HostGovernor> {
        &self.governor
    }

    /// The shared scope handle. Most tools never need this — scope is enforced
    /// at egress inside [`send`](Self::send) — but the browser crawler, which
    /// navigates headless Chromium directly rather than through `send`, uses it
    /// to gate a URL before loading it.
    pub fn scope(&self) -> &Arc<ScopeGuard> {
        &self.scope
    }

    pub async fn send(&self, req: SendRequest) -> Result<SendResponse> {
        // *Hard gate at the egress point*. Even if a tool/agent constructs
        //    an out-of-scope SendRequest, we refuse here.
        let target = request_target(&req.raw);
        let in_scope = match &target {
            Some(target) => self
                .scope
                .is_in_scope(&req.scheme, &req.host, req.port, target),
            // A malformed request line could reach any path on the host.
            None => self.scope.is_whole_host_in_scope(&req.scheme, &req.host),
        };
        if !in_scope {
            return Err(anyhow!(
                "out of scope: {}://{}:{}{}",
                req.scheme,
                req.host,
                req.port,
                target.as_deref().unwrap_or(
                    " (malformed request line, and scope rules limit paths on this host)"
                )
            ));
        }
        let path = target.unwrap_or_else(|| "/".to_string());

        let Some(hooks) = self.sessions.clone() else {
            return self.dispatch(&req).await;
        };
        let Some(rule) = req
            .session_rule
            .or_else(|| hooks.resolve(&req.source, &req.host, &path))
        else {
            return self.dispatch(&req).await;
        };

        if hooks.needs_login(rule) {
            hooks.login(rule, 0, self).await;
        }
        let seen = hooks.login_count(rule);
        let resp = self.dispatch_in_session(&req, rule, hooks.as_ref()).await?;
        if hooks.is_logged_out(rule, &resp) && hooks.login(rule, seen, self).await {
            return self.dispatch_in_session(&req, rule, hooks.as_ref()).await;
        }
        Ok(resp)
    }

    /// Send `req` with the rule's cookies, then harvest the response's.
    async fn dispatch_in_session(
        &self,
        req: &SendRequest,
        rule: Uuid,
        hooks: &dyn SessionHooks,
    ) -> Result<SendResponse> {
        let mut req = req.clone();
        let source = req.source.clone();
        hooks.decorate(rule, &source, &mut req);
        let resp = self.dispatch(&req).await?;
        hooks.observe(rule, &req.host, &resp);
        Ok(resp)
    }

    /// Put one request on the wire, behind the SSRF guard and host limits.
    async fn dispatch(&self, req: &SendRequest) -> Result<SendResponse> {
        // 1. SSRF guard: resolve the name and pin the connection to a
        //    validated, externally-routable IP (rejects internal/metadata
        //    targets and closes DNS rebinding).
        let addrs =
            ssrf::resolve_validated(&req.host, req.port, self.private_targets_allowed()).await?;

        // 2. Per-host gate: breaker → concurrency permit → rate token. The
        //    permit is held until the end of this request. Bulk tools wait out
        //    a paused host so a short outage costs them no work.
        let host = &req.host;
        let _permit = match req.source {
            ToolSource::Intruder { .. }
            | ToolSource::Scanner { .. }
            | ToolSource::Crawler { .. } => self.governor.acquire_patiently(host).await?,
            _ => self.governor.acquire(host).await?,
        };

        let started = Instant::now();
        let dispatch = self.exchange(req, &addrs).await;

        // 3. Feed the breaker. Any response means the host is up, whatever its
        //    status: 5xx answers are routine when fuzzing.
        self.governor.record(host, dispatch.is_ok());

        let raw = dispatch?;
        let status = response::status(&raw).ok_or_else(|| anyhow!("invalid HTTP response"))?;
        Ok(SendResponse {
            status,
            raw,
            latency_ms: started.elapsed().as_millis() as u32,
        })
    }

    async fn exchange(&self, req: &SendRequest, addrs: &[SocketAddr]) -> Result<Bytes> {
        let tcp = connect(addrs, req.timeout).await?;
        tcp.set_nodelay(true).ok();
        if req.scheme != "https" {
            return round_trip(tcp, req).await;
        }
        let connector = TlsConnector::from(self.tls_config.clone());
        let server_name = ServerName::try_from(ssrf::bare_host(&req.host).to_string())?;
        let tls = tokio::time::timeout(req.timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake timeout"))??;
        round_trip(tls, req).await
    }
}

/// Connect to the first address that answers. Each gets an equal share of the
/// time left, so one that drops packets cannot use up the whole timeout.
async fn connect(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    let mut last = anyhow!("no addresses to connect to");
    for (i, addr) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        let share = left / (addrs.len() - i) as u32;
        last = match tokio::time::timeout(share, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => anyhow!("connect to {addr}: {e}"),
            Err(_) => anyhow!("connect timeout"),
        };
    }
    Err(last)
}

async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    req: &SendRequest,
) -> Result<Bytes> {
    tokio::time::timeout(req.timeout, async {
        stream.write_all(&req.raw).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| anyhow!("write timeout"))??;
    let method = request_line(&req.raw).next().unwrap_or_default();
    response::read_response(&mut stream, method, req.timeout).await
}

/// The words of the request line. Servers skip blank lines before it.
fn request_line(raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    raw.trim_ascii_start()
        .split(|b| *b == b'\n')
        .next()
        .unwrap_or_default()
        .split(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        .filter(|word| !word.is_empty())
}

/// The request target as sent, or `None` when the request line is malformed
/// enough that servers could disagree on it. Headers play no part, so requests
/// with deliberately broken ones can still be sent.
fn request_target(raw: &[u8]) -> Option<String> {
    let words: Vec<&[u8]> = request_line(raw).take(4).collect();
    match words[..] {
        [_, target] => Some(target),
        [_, target, version] if version.to_ascii_uppercase().starts_with(b"HTTP/") => Some(target),
        _ => None,
    }
    .map(|t| String::from_utf8_lossy(t).into_owned())
}

/// TLS client config that accepts **any** server certificate.
///
/// SECURITY: this is deliberate for a web-security testing tool — targets
/// routinely use self-signed, expired, or hostname-mismatched certificates,
/// and refusing them would make the tool unusable. The consequence is that
/// traffic sent here (repeater / scanner / intruder / crawler / plugin), which
/// may carry session-handling cookies injected by the session hooks, is NOT
/// protected against a network man-in-the-middle on the path to the target.
/// This is acceptable within the tool's threat model (the operator is already
/// attacking the target) but is documented in SECURITY.md. A verifying mode is
/// a potential future opt-in.
fn insecure_tls_client_config() -> Arc<ClientConfig> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny;
    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
            ]
        }
    }
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_falls_back_to_the_next_address() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = closed.local_addr().unwrap();
        drop(closed);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(2);
        let stream = connect(&[dead, live], timeout).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live);
        assert!(connect(&[dead], timeout).await.is_err());
    }
}
