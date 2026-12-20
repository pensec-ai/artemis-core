//! Deployable OAST collaborator server: the DNS / HTTP / SMTP listeners and
//! bearer-protected poll API from [`artemis_collaborator::server`]. All config
//! comes from environment variables (or matching `--flag value` arguments):
//!
//! ```text
//! COLLAB_DOMAIN      OAST base domain, e.g. oast.example.net   (required)
//! COLLAB_TOKEN       bearer token for the poll API             (required)
//! COLLAB_RESOLVE_IP  IPv4 returned for A queries   (default 127.0.0.1)
//! COLLAB_DNS_BIND    DNS   UDP bind   (default 0.0.0.0:53)
//! COLLAB_HTTP_BIND   HTTP  TCP bind   (default 0.0.0.0:80)
//! COLLAB_SMTP_BIND   SMTP  TCP bind   (default 0.0.0.0:25)
//! COLLAB_POLL_BIND   poll  TCP bind   (default 0.0.0.0:8080)
//! ```

use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{Context, Result};
use artemis_collaborator::server::{
    serve_dns, serve_http_recorder, serve_poll_api, serve_smtp, Shared,
};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let domain =
        cfg("COLLAB_DOMAIN", "--domain").context("COLLAB_DOMAIN (or --domain) is required")?;
    let token = cfg("COLLAB_TOKEN", "--token").context("COLLAB_TOKEN (or --token) is required")?;

    let resolve_ip: Ipv4Addr = cfg("COLLAB_RESOLVE_IP", "--resolve-ip")
        .unwrap_or_else(|| "127.0.0.1".to_string())
        .parse()
        .context("COLLAB_RESOLVE_IP must be an IPv4 address")?;

    let dns_bind = bind("COLLAB_DNS_BIND", "--dns-bind", "0.0.0.0:53")?;
    let http_bind = bind("COLLAB_HTTP_BIND", "--http-bind", "0.0.0.0:80")?;
    let smtp_bind = bind("COLLAB_SMTP_BIND", "--smtp-bind", "0.0.0.0:25")?;
    let poll_bind = bind("COLLAB_POLL_BIND", "--poll-bind", "0.0.0.0:8080")?;

    let shared = Shared::new(domain.clone(), token).with_resolve_ip(resolve_ip);

    let (dns_addr, _dns) = serve_dns(dns_bind, shared.clone())
        .await
        .context("binding DNS responder")?;
    let (http_addr, _http) = serve_http_recorder(http_bind, shared.clone())
        .await
        .context("binding HTTP recorder")?;
    let (smtp_addr, _smtp) = serve_smtp(smtp_bind, shared.clone())
        .await
        .context("binding SMTP recorder")?;
    let (poll_addr, _poll) = serve_poll_api(poll_bind, shared.clone())
        .await
        .context("binding poll API")?;

    tracing::info!(%domain, %dns_addr, %http_addr, %smtp_addr, %poll_addr, "collaborator server up");

    tokio::signal::ctrl_c()
        .await
        .context("waiting for shutdown")?;
    tracing::info!("shutting down");
    Ok(())
}

/// Read a config value from an environment variable, or from a
/// `--flag value` pair on the command line.
fn cfg(env: &str, flag: &str) -> Option<String> {
    if let Ok(v) = std::env::var(env) {
        if !v.is_empty() {
            return Some(v);
        }
    }
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Resolve a socket-address config value with a default.
fn bind(env: &str, flag: &str, default: &str) -> Result<SocketAddr> {
    let raw = cfg(env, flag).unwrap_or_else(|| default.to_string());
    raw.parse()
        .with_context(|| format!("{env} ({flag}) must be a socket address, got {raw:?}"))
}
