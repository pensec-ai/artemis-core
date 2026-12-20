//! Secrets and credentials leaked into response bodies.

use std::sync::OnceLock;

use artemis_scanner::{Confidence, Evidence, ExchangeView, NewFinding, PassiveCheck, Severity};
use regex::Regex;

use super::{finding, is_textual};

/// Scans textual response bodies for credential/secret material: AWS keys,
/// JWTs, generic API-key/secret/token assignments, PEM private-key blocks and
/// Slack tokens. One finding is produced per distinct secret *kind* detected
/// (so a response leaking three AWS keys yields one AWS finding, not three).
pub struct ExposedSecret;

/// A labelled secret pattern.
struct Pattern {
    kind: &'static str,
    re: Regex,
}

/// Compiled secret patterns, built once on first use.
fn patterns() -> &'static [Pattern] {
    static PATS: OnceLock<Vec<Pattern>> = OnceLock::new();
    PATS.get_or_init(|| {
        let defs: &[(&str, &str)] = &[
            ("AWS access key ID", r"AKIA[0-9A-Z]{16}"),
            (
                "AWS secret access key",
                r#"(?i)aws[_-]?secret[_-]?access[_-]?key["'\s]*[:=]\s*["']?([A-Za-z0-9/+=]{40})"#,
            ),
            // JWT: three base64url segments, the first two beginning with the
            // base64 of `{"` (`eyJ`).
            (
                "JSON Web Token (JWT)",
                r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            ),
            // Generic `api_key = "…"` / `"secret": "…"` style assignments with
            // a long quoted value. Quotes + length keep false positives down.
            (
                "Hard-coded API key / secret / token",
                r#"(?i)(?:api[_-]?key|secret|token|passwd|password)["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,})["']"#,
            ),
            (
                "PEM private key block",
                r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
            ),
            ("Slack token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        ];
        defs.iter()
            .map(|(kind, pat)| Pattern {
                kind,
                re: Regex::new(pat).expect("valid secret regex"),
            })
            .collect()
    })
}

impl PassiveCheck for ExposedSecret {
    fn id(&self) -> &'static str {
        "secret.exposed"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Response body exposes a credential, API key or private key"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_textual(ex) || ex.resp_body.is_empty() {
            return Vec::new();
        }
        let body = ex.resp_body_str();

        let mut findings = Vec::new();
        for pat in patterns() {
            let Some(m) = pat.re.find(&body) else {
                continue;
            };
            let (start, end) = (m.start(), m.end());
            let preview = redact(m.as_str());
            let ev = Evidence {
                exchange_id: Some(ex.exchange_id.clone()),
                highlights: vec![[start as u64, end as u64]],
                note: format!("{}: {preview}", pat.kind),
                ..Default::default()
            };
            findings.push(finding(
                ex,
                self.id(),
                &format!("Exposed secret: {}", pat.kind),
                self.severity(),
                Confidence::Firm,
                None,
                format!(
                    "The response body contained what looks like a \
                     **{}** (`{preview}`).\n\n\
                     Secrets embedded in responses can be harvested by anyone \
                     who can read the page and typically grant direct access \
                     to backend services or user data.\n\n\
                     **Remediation:** remove the secret from the response, \
                     rotate/revoke it immediately, and serve credentials only \
                     to the server-side code that needs them.",
                    pat.kind
                ),
                ev,
            ));
        }
        findings
    }
}

/// Redact the middle of a matched secret for safe display in evidence,
/// keeping a short prefix and suffix so it can still be located.
fn redact(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 12 {
        // Short tokens (e.g. an AWS key ID) are low-entropy identifiers; show
        // them but still mask the tail.
        let keep = chars.len().min(4);
        let shown: String = chars[..keep].iter().collect();
        return format!("{shown}…");
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}
