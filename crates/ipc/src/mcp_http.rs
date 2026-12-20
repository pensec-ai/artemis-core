//! Streamable HTTP transport for the in-process MCP server.
//!
//! Starts an axum server on a loopback TCP port and nests rmcp's
//! `StreamableHttpService` at `/mcp`. Each HTTP session gets a fresh
//! `BusAdapter` that shares the same registry, AppDeps, approval
//! gateway, and audit writer with every other session — so an edit a
//! Cursor instance makes shows up to a Claude Code instance looking at
//! the same project.
//!
//! Loopback-only by design. The transport binds to `127.0.0.1` explicitly;
//! traffic from another machine is refused at the kernel level by not binding a
//! reachable address. Loopback binding does NOT stop a browser (or any other
//! local process) on the same machine, so two defences gate every `/mcp`
//! request:
//!
//!  1. A `Host`/authority guard rejects DNS-rebinding / CSRF attempts: a
//!     browser cannot forge the `Host` header, and after a rebind it carries
//!     the attacker's hostname, which we refuse. A request that carries *no*
//!     authority at all (neither a `Host` header nor a request-target
//!     authority) is refused outright rather than waved through — a missing
//!     guard is not an absent threat. When present, a non-loopback `Origin`
//!     is refused too.
//!  2. A per-session bearer token. [`start`] mints a fresh random token and
//!     returns it in [`HttpGatewayHandle::token`]; every `/mcp` request must
//!     present `Authorization: Bearer <token>` or it is answered `401`. This
//!     stops any *other* local process (which can trivially send a loopback
//!     `Host`) from driving the tool catalogue — only the operator, who was
//!     handed the token by the app, can call in.

use std::sync::Arc;

use artemis_audit::AuditWriter;
use artemis_capability_bus::ToolRegistry;
use artemis_mcp_server::BusAdapter;
use artemis_tools::AppDeps;
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::Router;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::GuiApprovalGateway;

/// Live handle for the HTTP server. Dropping it does NOT stop the
/// server (axum::serve runs forever on its own task) — call
/// [`HttpGatewayHandle::stop`] or use the handle's cancellation token.
#[derive(Clone)]
pub struct HttpGatewayHandle {
    pub port: u16,
    /// Per-session bearer token required on every `/mcp` request. Hand this
    /// to the harness alongside the URL (`Authorization: Bearer <token>`).
    pub token: String,
    pub cancel: CancellationToken,
}

impl HttpGatewayHandle {
    /// URL a harness configures its MCP server entry with.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    /// Signal the server to stop. Idempotent.
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

/// Mint a random per-session bearer token (~244 bits of entropy from two
/// v4 UUIDs, which draw from the platform CSPRNG). Hex only, so it survives
/// an `Authorization` header unescaped.
fn mint_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Constant-time byte comparison, so a token check can't be narrowed with a
/// timing side channel.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Start the HTTP MCP server on `127.0.0.1:port`. Pass `0` to let the
/// OS pick a free port (returned in [`HttpGatewayHandle::port`]).
///
/// The server runs on its own tokio task; this fn returns as soon as
/// the TCP listener is bound. Shut down by calling
/// [`HttpGatewayHandle::stop`].
pub async fn start(
    registry: Arc<ToolRegistry<AppDeps>>,
    deps: Arc<AppDeps>,
    gateway: Arc<GuiApprovalGateway>,
    audit: AuditWriter,
    port: u16,
) -> anyhow::Result<HttpGatewayHandle> {
    let cancel = CancellationToken::new();

    // Factory closure: build a fresh BusAdapter per rmcp session. All
    // four Arc'd dependencies are cheap to clone and shared across
    // sessions — one project, one view of state.
    let registry_f = registry.clone();
    let deps_f = deps.clone();
    let gateway_f = gateway.clone();
    let audit_f = audit.clone();

    let service = StreamableHttpService::new(
        move || {
            Ok(BusAdapter::new(
                registry_f.clone(),
                deps_f.clone(),
                gateway_f.clone() as artemis_capability_bus::ArcGateway,
                audit_f.clone(),
            ))
        },
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_json_response(true)
            .with_cancellation_token(cancel.child_token()),
    );

    let token = mint_token();
    let token_state: Arc<str> = Arc::from(token.as_str());
    let router = Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(token_state, guard_request));

    let bind = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&bind).await?;
    let actual_port = listener.local_addr()?.port();

    let shutdown = cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move { shutdown.cancelled_owned().await })
            .await;
    });

    Ok(HttpGatewayHandle {
        port: actual_port,
        token,
        cancel,
    })
}

/// Is `authority` (a `Host`/`Origin` host[:port], scheme stripped) a loopback
/// address? Accepts `127.0.0.1`, `localhost`, `::1`/`[::1]`.
fn authority_is_local(authority: &str) -> bool {
    // Strip a scheme if this came from an Origin (e.g. "http://127.0.0.1:1234").
    let after_scheme = authority.split("://").last().unwrap_or(authority);
    // Strip a trailing path, then the port.
    let hostport = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        // IPv6 literal "[::1]:port"
        rest.split(']').next().unwrap_or(rest)
    } else if hostport.matches(':').count() > 1 {
        // Bare IPv6 literal without brackets or port, e.g. "::1".
        hostport
    } else {
        hostport
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(hostport)
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// The three outcomes of the request guard, factored out of the axum
/// middleware so it can be unit-tested without a live server.
///
///  * authority absent or non-loopback, or a non-loopback `Origin` → `403`.
///  * authority OK but no / wrong bearer token → `401`.
///  * both OK → pass.
fn guard_decision(
    authority: Option<&str>,
    origin: Option<&str>,
    auth_header: Option<&str>,
    expected_token: &str,
) -> Result<(), StatusCode> {
    // (a) An authority (Host header or request-target authority) MUST be
    // present and loopback. Absent authority is refused, not skipped.
    match authority {
        Some(a) if authority_is_local(a) => {}
        _ => return Err(StatusCode::FORBIDDEN),
    }
    // A non-loopback `Origin`, when present, is a cross-site / rebound
    // browser request.
    if let Some(origin) = origin {
        if !authority_is_local(origin) {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    // (b) The per-session bearer token is mandatory.
    match auth_header.and_then(|v| v.strip_prefix("Bearer ")) {
        Some(tok) if ct_eq(tok.as_bytes(), expected_token.as_bytes()) => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Gate every `/mcp` request on a loopback authority (DNS-rebinding / CSRF
/// defence) and a valid per-session bearer token. See [`guard_decision`].
async fn guard_request(
    State(expected): State<Arc<str>>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    // Authority from the `Host` header, falling back to the request-target
    // authority (`:authority` in h2, absolute-form in h1).
    let authority: Option<String> = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()));
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    guard_decision(authority.as_deref(), origin, auth_header, &expected)?;
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::{authority_is_local, ct_eq, guard_decision};
    use axum::http::StatusCode;

    const TOK: &str = "0123456789abcdef0123456789abcdef";

    fn bearer(t: &str) -> String {
        format!("Bearer {t}")
    }

    #[test]
    fn missing_authority_is_rejected() {
        // No Host / authority at all → 403, even with a valid token.
        let auth = bearer(TOK);
        assert_eq!(
            guard_decision(None, None, Some(&auth), TOK),
            Err(StatusCode::FORBIDDEN),
        );
    }

    #[test]
    fn non_loopback_authority_is_rejected() {
        let auth = bearer(TOK);
        assert_eq!(
            guard_decision(Some("evil.com"), None, Some(&auth), TOK),
            Err(StatusCode::FORBIDDEN),
        );
    }

    #[test]
    fn loopback_authority_without_token_is_unauthorized() {
        assert_eq!(
            guard_decision(Some("127.0.0.1:7850"), None, None, TOK),
            Err(StatusCode::UNAUTHORIZED),
        );
    }

    #[test]
    fn loopback_authority_with_wrong_token_is_unauthorized() {
        let auth = bearer("deadbeefdeadbeefdeadbeefdeadbeef");
        assert_eq!(
            guard_decision(Some("localhost:7850"), None, Some(&auth), TOK),
            Err(StatusCode::UNAUTHORIZED),
        );
    }

    #[test]
    fn loopback_authority_with_right_token_passes() {
        let auth = bearer(TOK);
        assert_eq!(
            guard_decision(Some("127.0.0.1:7850"), None, Some(&auth), TOK),
            Ok(()),
        );
    }

    #[test]
    fn non_loopback_origin_is_rejected_even_with_token() {
        let auth = bearer(TOK);
        assert_eq!(
            guard_decision(
                Some("127.0.0.1:7850"),
                Some("http://evil.com"),
                Some(&auth),
                TOK,
            ),
            Err(StatusCode::FORBIDDEN),
        );
    }

    #[test]
    fn ct_eq_matches_only_identical() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn accepts_loopback_authorities() {
        for a in [
            "127.0.0.1:1234",
            "localhost:9",
            "127.0.0.1",
            "http://127.0.0.1:1234",
            "http://localhost:1234",
            "[::1]:1234",
            "::1",
        ] {
            assert!(authority_is_local(a), "{a} should be local");
        }
    }

    #[test]
    fn rejects_remote_authorities() {
        for a in [
            "evil.com",
            "evil.com:1234",
            "http://evil.com:1234",
            "169.254.169.254",
            "attacker.127.0.0.1.nip.io:1234",
            "null",
            "127.0.0.1.evil.com",
        ] {
            assert!(!authority_is_local(a), "{a} should be rejected");
        }
    }
}
