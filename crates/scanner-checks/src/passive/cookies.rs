//! Insecure `Set-Cookie` flags.

use artemis_scanner::{Confidence, ExchangeView, NewFinding, PassiveCheck, Severity};

use super::{evidence, finding, has_response};

/// Flags cookies set over HTTPS that are missing one or more of the
/// `Secure`, `HttpOnly` or `SameSite` attributes. One finding is produced per
/// affected cookie.
pub struct InsecureCookieFlags;

impl PassiveCheck for InsecureCookieFlags {
    fn id(&self) -> &'static str {
        "cookie.insecure_flags"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &'static str {
        "Set-Cookie over HTTPS missing Secure, HttpOnly or SameSite"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        // Cookie hardening is only meaningful (and `Secure` only enforceable)
        // on a TLS response.
        if ex.scheme != "https" || !has_response(ex) {
            return Vec::new();
        }

        let mut findings = Vec::new();
        // `resp_header` returns only the first match, so iterate directly to
        // catch every Set-Cookie header.
        for (k, v) in &ex.resp_headers {
            if !k.eq_ignore_ascii_case("Set-Cookie") {
                continue;
            }
            let missing = missing_flags(v);
            if missing.is_empty() {
                continue;
            }
            let name = cookie_name(v);
            let missing_list = missing.join(", ");
            findings.push(finding(
                ex,
                self.id(),
                &format!("Cookie `{name}` missing {missing_list}"),
                self.severity(),
                Confidence::Firm,
                Some("header:Set-Cookie".to_string()),
                format!(
                    "The cookie `{name}` was set over HTTPS without the \
                     following attribute(s): **{missing_list}**.\n\n\
                     - `Secure` keeps the cookie off plaintext HTTP requests.\n\
                     - `HttpOnly` hides it from JavaScript, limiting theft via \
                     XSS.\n\
                     - `SameSite` (Lax or Strict) blocks it from cross-site \
                     requests, mitigating CSRF.\n\n\
                     **Remediation:** set the missing attribute(s), e.g. \
                     `Set-Cookie: {name}=...; Secure; HttpOnly; SameSite=Lax`."
                ),
                evidence(ex, format!("Set-Cookie: {v}")),
            ));
        }
        findings
    }
}

/// The cookie name (text before the first `=`), or `<unnamed>` if absent.
fn cookie_name(set_cookie: &str) -> String {
    match set_cookie.split_once('=') {
        Some((name, _)) => name.trim().to_string(),
        None => "<unnamed>".to_string(),
    }
}

/// Which of the three hardening attributes are absent from a `Set-Cookie`
/// value, in a stable order. Attribute names are matched case-insensitively.
fn missing_flags(set_cookie: &str) -> Vec<&'static str> {
    let lower = set_cookie.to_ascii_lowercase();
    // Match on attribute boundaries so a cookie whose *value* happens to
    // contain "secure" isn't treated as carrying the flag.
    let has_attr = |attr: &str| {
        lower
            .split(';')
            .skip(1) // first segment is name=value
            .any(|seg| {
                let seg = seg.trim();
                seg == attr || seg.starts_with(&format!("{attr}="))
            })
    };

    let mut missing = Vec::new();
    if !has_attr("secure") {
        missing.push("Secure");
    }
    if !has_attr("httponly") {
        missing.push("HttpOnly");
    }
    if !has_attr("samesite") {
        missing.push("SameSite");
    }
    missing
}
