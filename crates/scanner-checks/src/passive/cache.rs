//! Cacheable sensitive responses.
//!
//! A response tied to a specific user (it sets a session cookie, or the request
//! that produced it was authenticated by a `Cookie`/`Authorization` header) must
//! not be stored by shared caches/proxies. Without an explicit
//! `Cache-Control: no-store`/`private` (or `no-cache`), such a response can be
//! served to a different user from an intermediary cache.

use artemis_scanner::{Confidence, ExchangeView, NewFinding, PassiveCheck, Severity};

use super::{evidence, finding, has_response, is_textual};

/// Flags an authenticated/sensitive response that is cacheable because it lacks
/// a `Cache-Control` directive that prevents shared storage.
pub struct SensitiveCache;

impl PassiveCheck for SensitiveCache {
    fn id(&self) -> &'static str {
        "cache.sensitive"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "Authenticated/sensitive response is cacheable (no Cache-Control: no-store/private)"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        // Only successful, content-bearing textual responses are worth caching
        // (and worth worrying about). Skip redirects/errors and binary assets.
        if !has_response(ex) || !(200..=299).contains(&ex.status) || !is_textual(ex) {
            return Vec::new();
        }

        // Is this response user-specific / sensitive?
        let sets_cookie = ex
            .resp_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"));
        let auth_gated =
            ex.req_header("Authorization").is_some() || ex.req_header("Cookie").is_some();
        if !sets_cookie && !auth_gated {
            return Vec::new();
        }

        // Does Cache-Control already forbid shared caching?
        let cc = ex
            .resp_header("Cache-Control")
            .map(|v| v.to_ascii_lowercase());
        let protected = cc.as_deref().is_some_and(|v| {
            v.contains("no-store") || v.contains("private") || v.contains("no-cache")
        });
        if protected {
            return Vec::new();
        }

        let why = match cc {
            None => "no `Cache-Control` header is present".to_string(),
            Some(v) => format!(
                "`Cache-Control: {}` does not prevent shared caching",
                v.trim()
            ),
        };
        let trigger = if sets_cookie {
            "sets a session cookie"
        } else {
            "was returned for an authenticated request"
        };

        vec![finding(
            ex,
            self.id(),
            "Cacheable sensitive response (missing Cache-Control: no-store/private)",
            self.severity(),
            Confidence::Firm,
            None,
            format!(
                "This response {trigger}, yet {why}.\n\n\
                 User-specific or authenticated content that is cacheable may be \
                 stored by a shared proxy or CDN and later served to a different \
                 user, disclosing session data or personal information.\n\n\
                 **Remediation:** send `Cache-Control: no-store` (or at least \
                 `private, no-cache`) and `Pragma: no-cache` on responses that \
                 depend on the authenticated user."
            ),
            evidence(ex, "Sensitive response is cacheable by shared caches"),
        )]
    }
}
