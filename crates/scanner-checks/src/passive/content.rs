//! Active mixed content: an HTTPS page that pulls executable sub-resources
//! (scripts, stylesheets, iframes, objects) over plaintext `http://`.
//!
//! Active mixed content is the dangerous kind: a network attacker can tamper
//! with the plaintext resource and inject script into the secure origin.
//! Browsers block most of it today, but its presence is a real defect and often
//! means the page is broken for users on strict browsers.

use std::sync::OnceLock;

use artemis_scanner::{Confidence, Evidence, ExchangeView, NewFinding, PassiveCheck, Severity};
use regex::Regex;

use super::{finding, is_html};

/// Flags HTTPS HTML whose body references `http://` scripts/styles/iframes/etc.
pub struct MixedContent;

/// Matches an active sub-resource element loaded over plaintext HTTP. We only
/// match element kinds that execute or render in the page's security context
/// (so a plain `<a href="http://…">` link is ignored).
fn mixed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Only the unambiguously *active* sub-resource elements — script,
        // iframe, object, embed — loaded over plaintext http. This deliberately
        // excludes `<a href>` (navigation) and `<link>` (rel is often canonical/
        // alternate, not a stylesheet), which would add noise.
        Regex::new(
            r#"(?is)<(?:script|iframe|object|embed)\b[^>]*\b(?:src|data)\s*=\s*["']http://[^"'>\s]+"#,
        )
        .expect("valid mixed-content regex")
    })
}

impl PassiveCheck for MixedContent {
    fn id(&self) -> &'static str {
        "content.mixed"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &'static str {
        "HTTPS page loads active sub-resources over plaintext http://"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        // Mixed content only exists on a secure page.
        if ex.scheme != "https" || !is_html(ex) {
            return Vec::new();
        }
        let body = ex.resp_body_str();
        let Some(m) = mixed_re().find(&body) else {
            return Vec::new();
        };
        let snippet: String = m.as_str().chars().take(120).collect();
        let ev = Evidence {
            exchange_id: Some(ex.exchange_id.clone()),
            highlights: vec![[m.start() as u64, m.end() as u64]],
            note: format!("Active mixed content: {snippet}"),
            ..Default::default()
        };
        vec![finding(
            ex,
            self.id(),
            "Active mixed content on an HTTPS page",
            self.severity(),
            Confidence::Firm,
            None,
            format!(
                "This page was served over HTTPS but references an active \
                 sub-resource over plaintext HTTP (`{snippet}`).\n\n\
                 An attacker on the network can modify the plaintext resource — \
                 a script, stylesheet or framed document — and thereby run code \
                 in the secure origin, defeating the point of TLS. Browsers also \
                 block much of this, so the feature may simply be broken.\n\n\
                 **Remediation:** load every sub-resource over HTTPS (use \
                 protocol-relative or absolute `https://` URLs) and deploy a CSP \
                 with `upgrade-insecure-requests` / `block-all-mixed-content`."
            ),
            ev,
        )]
    }
}
