//! Missing or weak security response headers.
//!
//! These are classic "defence in depth" headers whose absence is low severity
//! on its own but materially widens the blast radius of other bugs (protocol
//! downgrade, injected markup, clickjacking).

use artemis_scanner::{Confidence, ExchangeView, NewFinding, PassiveCheck, Severity};

use super::{evidence, finding, has_response, is_html};

/// Flags an HTTPS response that omits `Strict-Transport-Security`, leaving the
/// site open to TLS-stripping / downgrade on subsequent visits.
pub struct MissingHsts;

impl PassiveCheck for MissingHsts {
    fn id(&self) -> &'static str {
        "header.missing_hsts"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "HTTPS response is missing the Strict-Transport-Security header"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if ex.scheme != "https" || !has_response(ex) {
            return Vec::new();
        }
        if ex.resp_header("Strict-Transport-Security").is_some() {
            return Vec::new();
        }
        vec![finding(
            ex,
            self.id(),
            "Missing HTTP Strict Transport Security (HSTS) header",
            self.severity(),
            Confidence::Firm,
            None,
            "The response was served over HTTPS but did not set a \
             `Strict-Transport-Security` header.\n\n\
             Without HSTS a browser will still attempt plaintext HTTP on the \
             first visit and can be downgraded by an active network attacker \
             (SSL stripping), exposing cookies and session tokens.\n\n\
             **Remediation:** send \
             `Strict-Transport-Security: max-age=31536000; includeSubDomains` \
             (consider `preload`) on all HTTPS responses."
                .to_string(),
            evidence(ex, "No Strict-Transport-Security response header present"),
        )]
    }
}

/// Flags an HTML response with no `Content-Security-Policy`, the primary
/// mitigation against cross-site scripting and data-injection attacks.
pub struct MissingCsp;

impl PassiveCheck for MissingCsp {
    fn id(&self) -> &'static str {
        "header.missing_csp"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "HTML response is missing a Content-Security-Policy header"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) {
            return Vec::new();
        }
        if ex.resp_header("Content-Security-Policy").is_some() {
            return Vec::new();
        }
        vec![finding(
            ex,
            self.id(),
            "Missing Content-Security-Policy (CSP) header",
            self.severity(),
            Confidence::Firm,
            None,
            "This HTML response did not set a `Content-Security-Policy` \
             header.\n\n\
             A CSP constrains which scripts, styles and other resources the \
             page may load and execute, and is the most effective single \
             mitigation against cross-site scripting (XSS).\n\n\
             **Remediation:** deploy a restrictive policy such as \
             `Content-Security-Policy: default-src 'self'; object-src 'none'; \
             frame-ancestors 'none'; base-uri 'self'`, tightening the source \
             lists to the origins the application actually needs."
                .to_string(),
            evidence(ex, "No Content-Security-Policy response header present"),
        )]
    }
}

/// Flags an HTML response that can be framed by any origin — it sets neither
/// `X-Frame-Options` nor a CSP `frame-ancestors` directive — enabling
/// clickjacking.
pub struct MissingXfo;

impl PassiveCheck for MissingXfo {
    fn id(&self) -> &'static str {
        "header.missing_xfo"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "HTML response has no clickjacking protection (X-Frame-Options / CSP frame-ancestors)"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) {
            return Vec::new();
        }
        if ex.resp_header("X-Frame-Options").is_some() {
            return Vec::new();
        }
        // A CSP `frame-ancestors` directive supersedes X-Frame-Options, so the
        // page is protected if the policy constrains framing.
        let csp_protects = ex
            .resp_header("Content-Security-Policy")
            .is_some_and(|csp| csp.to_ascii_lowercase().contains("frame-ancestors"));
        if csp_protects {
            return Vec::new();
        }
        vec![finding(
            ex,
            self.id(),
            "Missing clickjacking protection (no X-Frame-Options or CSP frame-ancestors)",
            self.severity(),
            Confidence::Firm,
            None,
            "This HTML response set neither an `X-Frame-Options` header nor a \
             `frame-ancestors` directive in its Content-Security-Policy.\n\n\
             Any site can therefore embed this page in an `<iframe>` and trick \
             a victim into interacting with it (clickjacking / UI redress).\n\n\
             **Remediation:** send `X-Frame-Options: DENY` (or `SAMEORIGIN`) \
             and, preferably, a CSP `frame-ancestors 'none'` (or an explicit \
             allow-list) directive."
                .to_string(),
            evidence(
                ex,
                "Neither X-Frame-Options nor CSP frame-ancestors present",
            ),
        )]
    }
}

/// Flags an HTML response that omits `X-Content-Type-Options: nosniff` (or sets
/// it to something else). Without it, legacy browsers may MIME-sniff a response
/// and execute e.g. an uploaded "image" or JSON blob as HTML/JavaScript.
pub struct MissingXcto;

impl PassiveCheck for MissingXcto {
    fn id(&self) -> &'static str {
        "header.missing_xcto"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "Response is missing X-Content-Type-Options: nosniff"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) {
            return Vec::new();
        }
        // Present *and* correct is the only safe state; a wrong value (or a
        // missing header) leaves sniffing enabled.
        let nosniff = ex
            .resp_header("X-Content-Type-Options")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"));
        if nosniff {
            return Vec::new();
        }
        let present = ex.resp_header("X-Content-Type-Options");
        let note = match present {
            Some(v) => format!("X-Content-Type-Options present but not `nosniff`: {v}"),
            None => "No X-Content-Type-Options response header present".to_string(),
        };
        vec![finding(
            ex,
            self.id(),
            "Missing X-Content-Type-Options (MIME-sniffing) header",
            self.severity(),
            Confidence::Firm,
            None,
            "This HTML response did not set `X-Content-Type-Options: nosniff`.\n\n\
             Without it, some browsers ignore the declared `Content-Type` and \
             guess (\"sniff\") the type from the bytes, which can turn a \
             user-controlled upload or a JSON/text response into executable \
             HTML or JavaScript in the victim's origin.\n\n\
             **Remediation:** send `X-Content-Type-Options: nosniff` on all \
             responses and serve each resource with its correct `Content-Type`."
                .to_string(),
            evidence(ex, note),
        )]
    }
}

/// Flags an HTML response with no `Referrer-Policy`, which can leak the full
/// URL (path + query, often carrying tokens or identifiers) to third-party
/// origins via the `Referer` header.
pub struct MissingReferrerPolicy;

impl PassiveCheck for MissingReferrerPolicy {
    fn id(&self) -> &'static str {
        "header.missing_referrer_policy"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "HTML response is missing a Referrer-Policy header"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) {
            return Vec::new();
        }
        if ex.resp_header("Referrer-Policy").is_some() {
            return Vec::new();
        }
        vec![finding(
            ex,
            self.id(),
            "Missing Referrer-Policy header",
            self.severity(),
            Confidence::Firm,
            None,
            "This HTML response did not set a `Referrer-Policy` header.\n\n\
             Under the browser default, navigations and sub-resource requests \
             to other origins may send the full referring URL — including the \
             path and query string, which frequently carry session tokens, \
             reset codes or object identifiers — in the `Referer` header.\n\n\
             **Remediation:** send a restrictive policy such as \
             `Referrer-Policy: strict-origin-when-cross-origin` (or \
             `no-referrer` for the most sensitive pages)."
                .to_string(),
            evidence(ex, "No Referrer-Policy response header present"),
        )]
    }
}

/// Flags an HTML response with no `Permissions-Policy` (nor the legacy
/// `Feature-Policy`), leaving powerful browser features (camera, microphone,
/// geolocation, …) unconstrained for the document and any frames it embeds.
pub struct MissingPermissionsPolicy;

impl PassiveCheck for MissingPermissionsPolicy {
    fn id(&self) -> &'static str {
        "header.missing_permissions_policy"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "HTML response is missing a Permissions-Policy header"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) {
            return Vec::new();
        }
        // The old `Feature-Policy` header serves the same purpose; treat its
        // presence as adequate so we don't double-flag transitional configs.
        if ex.resp_header("Permissions-Policy").is_some()
            || ex.resp_header("Feature-Policy").is_some()
        {
            return Vec::new();
        }
        vec![finding(
            ex,
            self.id(),
            "Missing Permissions-Policy header",
            self.severity(),
            Confidence::Firm,
            None,
            "This HTML response did not set a `Permissions-Policy` header.\n\n\
             Permissions-Policy lets a site disable powerful browser features \
             (camera, microphone, geolocation, autoplay, USB, …) for itself and \
             for any content it frames. Without it, injected or embedded \
             content can request those features unconstrained.\n\n\
             **Remediation:** send a least-privilege policy, e.g. \
             `Permissions-Policy: camera=(), microphone=(), geolocation=()`, \
             enabling only the features the application actually uses."
                .to_string(),
            evidence(ex, "No Permissions-Policy response header present"),
        )]
    }
}
