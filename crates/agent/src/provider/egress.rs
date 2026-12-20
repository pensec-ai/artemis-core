//! Egress guard wrapping every outbound provider call to enforce two
//! cross-cutting concerns:
//!
//! - **Airgap mode** (per-engagement): when on, only loopback URLs are
//!   allowed, so a leaked API key can't exfiltrate anything.
//! - **Per-session budgets**: every [`UsageReport`] ticks counters; once the
//!   cap trips, the next `record_usage` fails with
//!   [`ProviderError::BudgetExceeded`].

use super::{ProviderError, UsageReport};
use artemis_sendengine::ssrf::ip_is_blocked;
use dashmap::DashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Default)]
pub struct EgressGuard {
    pub airgap: AtomicBool,
    pub per_session: DashMap<Uuid, Arc<EgressBudget>>,
}

impl EgressGuard {
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn set_airgap(&self, on: bool) {
        self.airgap.store(on, Ordering::Release);
    }
    pub fn airgap_on(&self) -> bool {
        self.airgap.load(Ordering::Acquire)
    }

    /// Gate an outbound URL. In airgap mode any non-loopback host is
    /// rejected with [`ProviderError::AirgapBlocked`].
    pub fn allow(&self, url: &url::Url) -> Result<(), ProviderError> {
        if self.airgap_on() && !is_loopback(url) {
            return Err(ProviderError::AirgapBlocked(url.to_string()));
        }
        Ok(())
    }

    pub fn budget_for(&self, session: Uuid) -> Arc<EgressBudget> {
        self.per_session
            .entry(session)
            .or_insert_with(|| Arc::new(EgressBudget::default()))
            .clone()
    }

    /// Record a usage report against a session's budget, returning
    /// [`ProviderError::BudgetExceeded`] once a configured token or dollar
    /// cap is exceeded.
    pub fn record_usage(&self, session: Uuid, u: &UsageReport) -> Result<(), ProviderError> {
        let b = self.budget_for(session);
        let total = (u.input_tokens + u.output_tokens) as u64;
        b.used_tokens.fetch_add(total, Ordering::Relaxed);
        b.used_micro_usd.fetch_add(
            (u.estimated_cost_usd * 1_000_000.0).round() as u64,
            Ordering::Relaxed,
        );
        let max_tokens = b.max_tokens.load(Ordering::Relaxed);
        if max_tokens > 0 && b.used_tokens.load(Ordering::Relaxed) > max_tokens {
            return Err(ProviderError::BudgetExceeded(format!(
                "token budget of {max_tokens} exhausted"
            )));
        }
        let max_micro = b.max_micro_usd.load(Ordering::Relaxed);
        if max_micro > 0 && b.used_micro_usd.load(Ordering::Relaxed) > max_micro {
            return Err(ProviderError::BudgetExceeded(format!(
                "cost budget of ${:.4} exhausted",
                max_micro as f64 / 1e6
            )));
        }
        Ok(())
    }
}

/// Per-session token + cost accounting for the egress guard.
#[derive(Default, Debug)]
pub struct EgressBudget {
    pub max_tokens: AtomicU64,
    pub used_tokens: AtomicU64,
    /// Cost cap in micro-dollars (1e-6 USD).
    pub max_micro_usd: AtomicU64,
    pub used_micro_usd: AtomicU64,
}

impl EgressBudget {
    pub fn set_max_tokens(&self, n: u64) {
        self.max_tokens.store(n, Ordering::Relaxed);
    }
    pub fn set_max_usd(&self, dollars: f64) {
        self.max_micro_usd
            .store((dollars * 1_000_000.0).round() as u64, Ordering::Relaxed);
    }
    pub fn used_tokens(&self) -> u64 {
        self.used_tokens.load(Ordering::Relaxed)
    }
    pub fn used_usd(&self) -> f64 {
        self.used_micro_usd.load(Ordering::Relaxed) as f64 / 1_000_000.0
    }
    pub fn max_tokens(&self) -> u64 {
        self.max_tokens.load(Ordering::Relaxed)
    }
    pub fn max_usd(&self) -> f64 {
        self.max_micro_usd.load(Ordering::Relaxed) as f64 / 1_000_000.0
    }
}

pub(crate) fn is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost" || d.ends_with(".localhost"),
        None => false,
    }
}

/// Resolve a URL's `host:port` to socket addresses synchronously. A literal
/// IP resolves without touching DNS; a hostname goes through the system
/// resolver (`getaddrinfo`).
fn resolve_addrs(url: &url::Url) -> Result<Vec<SocketAddr>, ProviderError> {
    let host = url
        .host_str()
        .ok_or_else(|| ProviderError::Request(format!("provider url has no host: {url}")))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ProviderError::Request(format!("cannot resolve {host}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(ProviderError::Request(format!(
            "no addresses for {host}:{port}"
        )));
    }
    Ok(addrs)
}

/// SSRF denylist check over a resolved address set. Any address blocked by the
/// shared [`ip_is_blocked`] denylist rejects the whole set, UNLESS `allow_local`
/// is set and every resolved address is loopback (an intentional local model).
fn ssrf_check(addrs: &[SocketAddr], allow_local: bool) -> Result<(), ProviderError> {
    if !addrs.iter().any(|a| ip_is_blocked(a.ip())) {
        return Ok(());
    }
    let all_loopback = addrs.iter().all(|a| a.ip().is_loopback());
    if allow_local && all_loopback {
        return Ok(());
    }
    let ips = addrs
        .iter()
        .map(|a| a.ip().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Err(ProviderError::Request(format!(
        "egress blocked by SSRF guard: host resolves to a non-routable/internal address ({ips})"
    )))
}

/// Per-call egress gate for a provider: enforces the runtime **airgap** toggle
/// and the **SSRF** denylist for every outbound provider URL.
///
/// * Airgap (checked live each call, so a runtime toggle takes effect at once):
///   when on, any non-loopback host is rejected with
///   [`ProviderError::AirgapBlocked`].
/// * SSRF: the host is resolved and every resulting IP checked against the
///   shared denylist (loopback, link-local `169.254.169.254`, RFC1918, CGNAT,
///   NAT64/mapped embeddings, …). A blocked address is rejected unless
///   `allow_local` is set and the host is purely loopback (a local model).
///
/// `allow_local` is true only for an explicit local provider (OpenAI-compat
/// pointed at a loopback base_url); hosted OpenAI/Anthropic pass `false`.
pub fn validate_egress(
    guard: &EgressGuard,
    url: &url::Url,
    allow_local: bool,
) -> Result<(), ProviderError> {
    // Airgap first so an airgapped session fails fast with AirgapBlocked
    // (and without a DNS lookup) rather than a resolve error.
    if guard.airgap_on() && !is_loopback(url) {
        return Err(ProviderError::AirgapBlocked(url.to_string()));
    }
    let addrs = resolve_addrs(url)?;
    ssrf_check(&addrs, allow_local)
}

/// Construction-time resolve + SSRF validation used to **pin** a provider's
/// HTTP client to a validated IP (`reqwest`'s `.resolve(host, addr)`), closing
/// the DNS-rebinding window between validation and connect.
///
/// Returns `Some((host, addr))` to pin on success. A *blocked* resolved address
/// is a hard error, so a dangerous `base_url` (e.g. `http://169.254.169.254/`)
/// is rejected at build. A resolution *failure* (e.g. DNS offline) returns
/// `None` — pinning is skipped and the per-call [`validate_egress`] still
/// enforces the policy — so a provider for a legitimate hosted endpoint can
/// still be built while airgapped/offline. Airgap is intentionally NOT checked
/// here; it is a per-call runtime toggle.
pub fn resolve_and_pin(
    url: &url::Url,
    allow_local: bool,
) -> Result<Option<(String, SocketAddr)>, ProviderError> {
    let host = match url.host_str() {
        Some(h) => h.to_string(),
        None => return Ok(None),
    };
    let addrs = match resolve_addrs(url) {
        Ok(a) => a,
        // DNS unavailable at build time: skip the pin, defer to per-call gate.
        Err(_) => return Ok(None),
    };
    // A resolved-but-blocked address rejects the build outright.
    ssrf_check(&addrs, allow_local)?;
    Ok(Some((host, addrs[0])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    #[test]
    fn airgap_blocks_remote() {
        let g = EgressGuard::default();
        g.set_airgap(true);
        let u = Url::parse("https://api.openai.com/v1").unwrap();
        assert!(matches!(g.allow(&u), Err(ProviderError::AirgapBlocked(_))));
    }

    #[test]
    fn airgap_allows_localhost() {
        let g = EgressGuard::default();
        g.set_airgap(true);
        let u = Url::parse("http://localhost:1234/v1").unwrap();
        assert!(g.allow(&u).is_ok());
    }

    #[test]
    fn airgap_allows_loopback_ip() {
        let g = EgressGuard::default();
        g.set_airgap(true);
        assert!(g
            .allow(&Url::parse("http://127.0.0.1:11434/v1").unwrap())
            .is_ok());
    }

    #[test]
    fn airgap_off_allows_remote() {
        let g = EgressGuard::default();
        let u = Url::parse("https://api.openai.com/v1").unwrap();
        assert!(g.allow(&u).is_ok());
    }

    #[test]
    fn token_budget_trips() {
        let g = EgressGuard::default();
        let id = Uuid::now_v7();
        g.budget_for(id).set_max_tokens(10);
        let r = g.record_usage(
            id,
            &UsageReport {
                input_tokens: 100,
                output_tokens: 100,
                ..Default::default()
            },
        );
        assert!(matches!(r, Err(ProviderError::BudgetExceeded(_))));
    }

    #[test]
    fn usd_budget_trips() {
        let g = EgressGuard::default();
        let id = Uuid::now_v7();
        g.budget_for(id).set_max_usd(0.01);
        let r = g.record_usage(
            id,
            &UsageReport {
                input_tokens: 1,
                output_tokens: 1,
                estimated_cost_usd: 0.05,
                ..Default::default()
            },
        );
        assert!(matches!(r, Err(ProviderError::BudgetExceeded(_))));
    }

    // --- shared egress-validation helper (used by every provider) ----------

    #[test]
    fn validate_egress_airgap_blocks_remote_literal() {
        let g = EgressGuard::default();
        g.set_airgap(true);
        // A public literal IP keeps the test hermetic (airgap rejects before
        // any DNS/connect).
        let u = Url::parse("https://1.1.1.1/v1").unwrap();
        assert!(matches!(
            validate_egress(&g, &u, false),
            Err(ProviderError::AirgapBlocked(_))
        ));
    }

    #[test]
    fn validate_egress_airgap_allows_loopback() {
        let g = EgressGuard::default();
        g.set_airgap(true);
        let u = Url::parse("http://127.0.0.1:1234/v1").unwrap();
        // Loopback is permitted in airgap only for an explicit local provider.
        assert!(validate_egress(&g, &u, true).is_ok());
    }

    #[test]
    fn validate_egress_ssrf_rejects_metadata_ip() {
        let g = EgressGuard::default(); // airgap OFF — pure SSRF path
        let u = Url::parse("http://169.254.169.254/latest/meta-data/").unwrap();
        assert!(matches!(
            validate_egress(&g, &u, false),
            Err(ProviderError::Request(_))
        ));
        // Even with allow_local, a non-loopback internal address stays blocked.
        assert!(validate_egress(&g, &u, true).is_err());
    }

    #[test]
    fn validate_egress_ssrf_rejects_private_ip() {
        let g = EgressGuard::default();
        let u = Url::parse("http://10.0.0.1/v1").unwrap();
        assert!(validate_egress(&g, &u, false).is_err());
    }

    #[test]
    fn validate_egress_loopback_only_for_local_provider() {
        let g = EgressGuard::default(); // airgap OFF
        let u = Url::parse("http://127.0.0.1:11434/v1").unwrap();
        // A non-local provider may NOT point at loopback (localhost SSRF).
        assert!(validate_egress(&g, &u, false).is_err());
        // An explicit local provider may.
        assert!(validate_egress(&g, &u, true).is_ok());
    }

    #[test]
    fn validate_egress_allows_public_literal() {
        let g = EgressGuard::default();
        let u = Url::parse("https://1.1.1.1/v1").unwrap();
        assert!(validate_egress(&g, &u, false).is_ok());
    }

    #[test]
    fn resolve_and_pin_rejects_blocked_literal_at_build() {
        // 169.254.169.254 / 10.0.0.1 / localhost all resolve deterministically
        // and must be rejected at construction.
        for s in [
            "http://169.254.169.254/",
            "http://10.0.0.1/v1",
            "http://127.0.0.1:1234/v1", // non-local: loopback blocked
        ] {
            let u = Url::parse(s).unwrap();
            assert!(
                resolve_and_pin(&u, false).is_err(),
                "{s} should be rejected at build"
            );
        }
    }

    #[test]
    fn resolve_and_pin_pins_public_and_local() {
        // Public literal: pinned.
        let u = Url::parse("https://1.1.1.1/v1").unwrap();
        let pin = resolve_and_pin(&u, false).unwrap();
        assert_eq!(pin.unwrap().1.ip().to_string(), "1.1.1.1");
        // Loopback with allow_local: pinned.
        let u = Url::parse("http://127.0.0.1:1234/v1").unwrap();
        let pin = resolve_and_pin(&u, true).unwrap();
        assert!(pin.unwrap().1.ip().is_loopback());
    }
}
