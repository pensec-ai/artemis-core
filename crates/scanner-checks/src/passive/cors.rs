//! Permissive CORS (cross-origin resource sharing) policy.
//!
//! A response's `Access-Control-Allow-Origin` (ACAO) decides who may read it
//! cross-origin. Three shapes are dangerous and detectable from a single
//! exchange:
//!
//! - **Reflected origin** — ACAO echoes the request `Origin` verbatim, so *any*
//!   site is allowed. Catastrophic with `Access-Control-Allow-Credentials:
//!   true`, which lets the attacker's page read authenticated responses.
//! - **`null` origin** — forgeable from a sandboxed iframe or `data:` URL.
//! - **Wildcard with credentials** — `ACAO: *` together with credentials is an
//!   outright misconfiguration (browsers reject the pair, but it signals the
//!   server is trying to allow both).
//!
//! A plain `ACAO: *` without credentials is intentional on many public APIs and
//! is deliberately *not* flagged.

use artemis_scanner::{Confidence, ExchangeView, NewFinding, PassiveCheck, Severity};

use super::{evidence, finding, has_response};

/// Permissive CORS policy on a response.
pub struct PermissiveCors;

impl PermissiveCors {
    /// Classify the policy into `(name, severity, confidence, why)` when it is
    /// dangerous, or `None` when it is safe/absent.
    fn classify(&self, ex: &ExchangeView) -> Option<(&'static str, Severity, Confidence, String)> {
        let acao = ex.resp_header("Access-Control-Allow-Origin")?;
        let credentialed = ex
            .resp_header("Access-Control-Allow-Credentials")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

        // Wildcard: only interesting when paired with credentials.
        if acao.trim() == "*" {
            return credentialed.then(|| {
                (
                    "wildcard",
                    Severity::High,
                    Confidence::Firm,
                    "`Access-Control-Allow-Origin: *` is combined with \
                     `Access-Control-Allow-Credentials: true`"
                        .to_string(),
                )
            });
        }

        // `null` is forgeable, so allowing it trusts any sandboxed context.
        if acao.trim().eq_ignore_ascii_case("null") {
            let sev = if credentialed {
                Severity::High
            } else {
                Severity::Medium
            };
            return Some((
                "null",
                sev,
                Confidence::Firm,
                "`Access-Control-Allow-Origin: null` trusts a forgeable origin".to_string(),
            ));
        }

        // Reflected origin: ACAO echoes the request Origin, and that origin is
        // cross-site. Reflecting the site's own origin is benign.
        let origin = ex.req_header("Origin")?;
        if acao.trim() == origin.trim() && !same_origin(origin, &ex.host) {
            let (sev, conf) = if credentialed {
                (Severity::High, Confidence::Certain)
            } else {
                (Severity::Medium, Confidence::Firm)
            };
            return Some((
                "reflected",
                sev,
                conf,
                format!("the request `Origin: {origin}` is reflected verbatim into ACAO"),
            ));
        }

        None
    }
}

impl PassiveCheck for PermissiveCors {
    fn id(&self) -> &'static str {
        "cors.permissive"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Permissive CORS policy (reflected origin, null origin, or wildcard with credentials)"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !has_response(ex) {
            return Vec::new();
        }
        let Some((kind, severity, confidence, why)) = self.classify(ex) else {
            return Vec::new();
        };
        let credentialed = ex
            .resp_header("Access-Control-Allow-Credentials")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let creds_note = if credentialed {
            " Because credentials are allowed, a malicious page can read this \
             user's authenticated responses."
        } else {
            ""
        };
        vec![finding(
            ex,
            self.id(),
            "Permissive CORS policy",
            severity,
            confidence,
            None,
            format!(
                "This response advertises a permissive cross-origin policy: {why}.{creds_note}\n\n\
                 **Remediation:** echo an `Access-Control-Allow-Origin` only for an explicit \
                 allow-list of trusted origins, never reflect the request `Origin` or allow \
                 `null`, and avoid pairing a wildcard with \
                 `Access-Control-Allow-Credentials: true`."
            ),
            evidence(ex, format!("permissive CORS policy ({kind})")),
        )]
    }
}

/// Whether a request `Origin` (`scheme://host[:port]`) names the same host the
/// exchange was served from. A reflected *same-site* origin is not a finding.
fn same_origin(origin: &str, host: &str) -> bool {
    let after_scheme = origin.split_once("://").map(|(_, r)| r).unwrap_or(origin);
    let origin_host = after_scheme
        .split(['/', ':'])
        .next()
        .unwrap_or(after_scheme);
    origin_host.eq_ignore_ascii_case(host)
}
