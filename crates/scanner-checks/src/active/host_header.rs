//! Host-header injection / routing-based SSRF (password-reset poisoning shape).
//!
//! Many apps build absolute URLs (password-reset links, redirects, cache keys)
//! from the request's `Host` or an `X-Forwarded-*` header, trusting it blindly.
//! If an attacker-chosen host is reflected back into a `Location` header or an
//! absolute URL in the body, those links point at the attacker — classic
//! password-reset poisoning and routing-based SSRF.
//!
//! The check runs once per target (triggered by the always-present `Host` header
//! point) and probes each spoofing vector — overriding `Host`, and injecting
//! `X-Forwarded-Host` / `X-Forwarded-For` / `Forwarded` — with a unique attacker
//! host. It fires when that host comes back as a URL authority. An out-of-band
//! variant additionally arms the OAST channel, so a server that *calls out* to the
//! spoofed host (without reflecting it) is still caught on callback.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, RequestTemplate,
    Severity,
};
use async_trait::async_trait;

use super::{finding, location_header, location_targets};

/// A unique attacker host; unique enough that its appearance as a URL authority
/// is not a coincidence.
const ATTACKER_HOST: &str = "artemis-hhi.attacker.example";

/// Host-header injection.
pub struct HostHeaderInjection;

#[async_trait]
impl ActiveCheck for HostHeaderInjection {
    fn id(&self) -> &'static str {
        "host_header.injection"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Host-header injection: an attacker-chosen Host / X-Forwarded-Host is reflected into an absolute URL"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        // Trigger once per target on the always-present Host header point; the
        // run probes every spoofing vector itself.
        point.kind == PointKind::Header && point.name.eq_ignore_ascii_case("host")
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        // --- In-band: each vector, looking for the host reflected as a URL -----
        for (vector, tmpl) in self.vectors(ctx, ATTACKER_HOST) {
            let resp = match ctx.send(tmpl.render()).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let reflected_in_location =
                location_header(&resp.raw).is_some_and(|l| poisons_location(&l, ATTACKER_HOST));
            let body = String::from_utf8_lossy(&resp.raw);
            // Require the host to appear as a URL *authority* (`//host`), not just
            // anywhere in the bytes — that is the poisoning signal.
            let reflected_in_body = body.contains(&format!("//{ATTACKER_HOST}"));
            if reflected_in_location || reflected_in_body {
                let where_ = if reflected_in_location {
                    "the `Location` header"
                } else {
                    "an absolute URL in the response body"
                };
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "Host-header injection",
                    self.severity(),
                    Confidence::Firm,
                    "An attacker-controlled host supplied via the request's host routing headers was \
                     reflected into an absolute URL in the response, so the application builds links \
                     (password-reset URLs, redirects) from an untrusted Host / X-Forwarded-Host. An \
                     attacker can poison those links to point at their own server. Build absolute \
                     URLs from a fixed, configured canonical host, and validate/ignore inbound host \
                     routing headers."
                        .to_string(),
                    format!(
                        "spoofing `{vector}` to `{ATTACKER_HOST}` surfaced it in {where_}"
                    ),
                )];
            }
        }

        // --- Out-of-band: a spoofed host the server might call out to ----------
        if let Some(payload) = ctx.oast_arm(
            self.id(),
            self.severity(),
            "Host-header injection (out-of-band call-out)",
            "An attacker-controlled host supplied via the request's host routing headers caused the \
             server to issue an out-of-band request to it — confirmed by a collaborator callback \
             carrying the unique payload id. The application trusts an untrusted Host / \
             X-Forwarded-Host when building outbound URLs (password-reset links, webhooks), so an \
             attacker can poison them. Build absolute URLs from a fixed canonical host and ignore \
             inbound host routing headers.",
            point,
        ) {
            for (_vector, tmpl) in self.vectors(ctx, &payload.host) {
                let _ = ctx.send(tmpl.render()).await;
            }
            // File nothing in-band: the driver confirms on callback.
        }

        Vec::new()
    }
}

/// Whether `location` carries `host` as a URL authority: the redirect target
/// itself, or a nested absolute URL such as an SSO `redirect_uri`.
fn poisons_location(location: &str, host: &str) -> bool {
    let lower = location.to_ascii_lowercase();
    location_targets(location, host)
        || lower.contains(&format!("//{host}"))
        || lower.contains(&format!("%2f%2f{host}"))
}

impl HostHeaderInjection {
    /// The spoofing vectors as `(label, request)` pairs, each setting `host` via a
    /// different routing header on a clone of the seed request.
    fn vectors(&self, ctx: &ActiveCtx, host: &str) -> Vec<(&'static str, RequestTemplate)> {
        vec![
            ("Host", self.with_host(ctx, host)),
            (
                "X-Forwarded-Host",
                self.with_added(ctx, "X-Forwarded-Host", host),
            ),
            (
                "X-Forwarded-For",
                self.with_added(ctx, "X-Forwarded-For", host),
            ),
            (
                "Forwarded",
                self.with_added(ctx, "Forwarded", &format!("host={host}")),
            ),
        ]
    }

    /// Seed clone with the `Host` header overwritten (added if somehow absent).
    fn with_host(&self, ctx: &ActiveCtx, host: &str) -> RequestTemplate {
        let mut t = ctx.template().clone();
        let mut found = false;
        for (k, v) in t.headers.iter_mut() {
            if k.eq_ignore_ascii_case("host") {
                *v = host.to_string();
                found = true;
            }
        }
        if !found {
            t.headers.push(("Host".to_string(), host.to_string()));
        }
        t
    }

    /// Seed clone with `name: value` added (replacing any existing same-named
    /// header), leaving the real `Host` intact.
    fn with_added(&self, ctx: &ActiveCtx, name: &str, value: &str) -> RequestTemplate {
        let mut t = ctx.template().clone();
        t.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        t.headers.push((name.to_string(), value.to_string()));
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_needs_the_host_as_an_authority() {
        for poisoned in [
            "https://h.example/reset",
            "https://www.h.example/",
            "https://idp.test/auth?redirect_uri=https%3A%2F%2Fh.example%2Fcb",
        ] {
            assert!(poisons_location(poisoned, "h.example"), "{poisoned}");
        }
        assert!(!poisons_location("/blocked?ip=h.example", "h.example"));
    }
}
