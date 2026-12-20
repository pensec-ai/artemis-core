//! Information disclosure: software version banners and verbose server-side
//! error / stack traces leaking into responses.

use std::sync::OnceLock;

use artemis_scanner::{Confidence, Evidence, ExchangeView, NewFinding, PassiveCheck, Severity};
use regex::Regex;

use super::{evidence, finding, has_response, is_html, is_textual};

/// Flags `Server` / `X-Powered-By` response headers that disclose a software
/// version (detected heuristically as "the value contains a digit"). One
/// finding per disclosing header.
pub struct ServerVersion;

impl PassiveCheck for ServerVersion {
    fn id(&self) -> &'static str {
        "info.server_version"
    }

    fn severity(&self) -> Severity {
        Severity::Info
    }

    fn description(&self) -> &'static str {
        "Server or X-Powered-By header discloses a software version"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        let mut findings = Vec::new();
        for header in ["Server", "X-Powered-By"] {
            let Some(value) = ex.resp_header(header) else {
                continue;
            };
            // A version is present only if the banner carries a digit;
            // a bare `Server: nginx` discloses nothing actionable.
            if !value.chars().any(|c| c.is_ascii_digit()) {
                continue;
            }
            findings.push(finding(
                ex,
                self.id(),
                &format!("Version disclosure in `{header}` header"),
                self.severity(),
                Confidence::Firm,
                Some(format!("header:{header}")),
                format!(
                    "The `{header}` response header disclosed `{value}`.\n\n\
                     Advertising exact product versions helps an attacker map \
                     the stack to known CVEs and narrows their exploit \
                     search.\n\n\
                     **Remediation:** suppress or genericise the banner \
                     (e.g. `server_tokens off;` in nginx, \
                     `ServerTokens Prod` / `ServerSignature Off` in Apache, \
                     remove `X-Powered-By`)."
                ),
                evidence(ex, format!("{header}: {value}")),
            ));
        }
        findings
    }
}

/// Flags responses whose body contains a verbose error message or stack trace,
/// which leak implementation detail (frameworks, file paths, SQL) useful to an
/// attacker.
pub struct StackTrace;

/// A labelled stack-trace / error signature.
struct Signature {
    label: &'static str,
    re: Regex,
}

/// Compiled stack-trace signatures, built once on first use.
fn signatures() -> &'static [Signature] {
    static SIGS: OnceLock<Vec<Signature>> = OnceLock::new();
    SIGS.get_or_init(|| {
        let defs: &[(&str, &str)] = &[
            (
                "Java exception",
                r"java\.lang\.[A-Za-z0-9_.]*(?:Exception|Error)",
            ),
            ("Python traceback", r"Traceback \(most recent call last\)"),
            ("Ruby backtrace", r"\.rb:\d+:in [`']"),
            // Node/V8/JVM "at fn (file:line:col)" stack frame.
            ("Stack frame", r"\n\s*at .+\(.*:\d+:\d+\)"),
            ("SQLSTATE error", r"SQLSTATE\[?"),
            ("Oracle DB error", r"ORA-\d{4,5}"),
            (
                "MySQL syntax error",
                r"You have an error in your SQL syntax",
            ),
            // PHP error with a file/line tail, to avoid matching a stray
            // "Warning:" in prose.
            (
                "PHP error",
                r"(?s)(?:Fatal error|Parse error|Warning):.{0,200}? on line \d+",
            ),
            ("Thread exception", r"Exception in thread"),
            (
                ".NET stack trace",
                r"\bat [A-Za-z0-9_.<>]+\.[A-Za-z0-9_<>]+\([^)]*\) in ",
            ),
        ];
        defs.iter()
            .map(|(label, pat)| Signature {
                label,
                // Patterns are compile-time constants; a bad one is a bug.
                re: Regex::new(pat).expect("valid stack-trace regex"),
            })
            .collect()
    })
}

impl PassiveCheck for StackTrace {
    fn id(&self) -> &'static str {
        "info.stack_trace"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &'static str {
        "Response body contains a verbose error message or stack trace"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_textual(ex) || ex.resp_body.is_empty() {
            return Vec::new();
        }
        let body = ex.resp_body_str();

        let mut labels = Vec::new();
        let mut first: Option<(usize, usize)> = None;
        for sig in signatures() {
            if let Some(m) = sig.re.find(&body) {
                labels.push(sig.label);
                let span = (m.start(), m.end());
                first = Some(match first {
                    Some(cur) if cur.0 <= span.0 => cur,
                    _ => span,
                });
            }
        }
        if labels.is_empty() {
            return Vec::new();
        }

        let (start, end) = first.unwrap_or((0, 0));
        let snippet = snippet_at(&body, start, end);
        let ev = Evidence {
            exchange_id: Some(ex.exchange_id.clone()),
            highlights: vec![[start as u64, end as u64]],
            note: format!("Matched: {} — near: {snippet}", labels.join(", ")),
            ..Default::default()
        };

        vec![finding(
            ex,
            self.id(),
            "Verbose error / stack trace in response",
            self.severity(),
            Confidence::Firm,
            None,
            format!(
                "The response body contained a server-side error or stack \
                 trace ({}).\n\n\
                 Stack traces leak framework names and versions, internal \
                 file paths, SQL fragments and other implementation detail \
                 that aids further attacks.\n\n\
                 **Remediation:** disable debug/verbose error pages in \
                 production and return a generic error page while logging the \
                 detail server-side.",
                labels.join(", ")
            ),
            ev,
        )]
    }
}

/// A short, single-line excerpt of `body` around `[start, end)` for evidence.
fn snippet_at(body: &str, start: usize, end: usize) -> String {
    // Clamp to char boundaries and cap length so evidence stays readable.
    let lo = floor_char_boundary(body, start.saturating_sub(16));
    let hi = ceil_char_boundary(body, (end + 16).min(body.len()));
    let raw = &body[lo..hi];
    let flat: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.trim();
    if flat.len() > 120 {
        format!("{}…", &flat[..floor_char_boundary(flat, 120)])
    } else {
        flat.to_string()
    }
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Flags a response whose body is an auto-generated directory index (Apache
/// `mod_autoindex`, nginx `autoindex`, IIS listing, Python `http.server`, …),
/// which exposes the file layout of the web root.
pub struct DirectoryListing;

fn directory_listing_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<title>\s*Index of /|<h1>\s*Index of /|Directory listing for |\[To Parent Directory\]"#,
        )
        .expect("valid directory-listing regex")
    })
}

impl PassiveCheck for DirectoryListing {
    fn id(&self) -> &'static str {
        "info.directory_listing"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "Response body is an auto-generated directory listing"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) || ex.resp_body.is_empty() {
            return Vec::new();
        }
        let body = ex.resp_body_str();
        let Some(m) = directory_listing_re().find(&body) else {
            return Vec::new();
        };
        let ev = Evidence {
            exchange_id: Some(ex.exchange_id.clone()),
            highlights: vec![[m.start() as u64, m.end() as u64]],
            note: format!("Directory-listing marker: {}", m.as_str().trim()),
            ..Default::default()
        };
        vec![finding(
            ex,
            self.id(),
            "Directory listing enabled",
            self.severity(),
            Confidence::Firm,
            None,
            format!(
                "The response for `{}` is an auto-generated directory index.\n\n\
                 Directory listing reveals every file in the directory — backups, \
                 source, logs and other artifacts the application never meant to \
                 link — giving an attacker a map of reachable content.\n\n\
                 **Remediation:** disable automatic indexing (`Options -Indexes` \
                 in Apache, `autoindex off;` in nginx) and place an index file in \
                 directories that must be browsable.",
                ex.path()
            ),
            ev,
        )]
    }
}

/// Flags a response body that leaks internal network details — RFC1918 private
/// IP addresses, internal hostnames (`.local`/`.internal`/…), or a bulk list of
/// email addresses. Gated to keep noise down (emails only fire in bulk).
pub struct PrivateLeak;

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").expect("valid ipv4 regex")
    })
}

fn internal_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[a-z0-9][a-z0-9-]*\.(?:local|internal|intranet|corp|lan)\b")
            .expect("valid internal-host regex")
    })
}

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").expect("valid email regex")
    })
}

/// True if the dotted quad is a routable-but-private RFC1918 address.
fn is_rfc1918(ip: &str) -> bool {
    let octets: Vec<u16> = ip.split('.').filter_map(|o| o.parse().ok()).collect();
    if octets.len() != 4 || octets.iter().any(|&o| o > 255) {
        return false;
    }
    let [a, b, _, _] = [octets[0], octets[1], octets[2], octets[3]];
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

impl PassiveCheck for PrivateLeak {
    fn id(&self) -> &'static str {
        "info.private_leak"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "Response body leaks private IPs, internal hostnames, or bulk email addresses"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_textual(ex) || ex.resp_body.is_empty() {
            return Vec::new();
        }
        let body = ex.resp_body_str();

        let mut private_ips: Vec<String> = ipv4_re()
            .find_iter(&body)
            .map(|m| m.as_str().to_string())
            .filter(|ip| is_rfc1918(ip))
            .collect();
        private_ips.sort();
        private_ips.dedup();

        let mut hosts: Vec<String> = internal_host_re()
            .find_iter(&body)
            .map(|m| m.as_str().to_ascii_lowercase())
            .collect();
        hosts.sort();
        hosts.dedup();

        let mut emails: Vec<String> = email_re()
            .find_iter(&body)
            .map(|m| m.as_str().to_ascii_lowercase())
            // A `.local`/internal host would also match the email tail; keep
            // real-looking addresses only.
            .collect();
        emails.sort();
        emails.dedup();

        // High-signal: any private IP or internal hostname. Emails are noisy on
        // legitimate pages, so only a *bulk* leak (a disclosed address list)
        // fires on emails alone.
        let email_bulk = emails.len() >= 5;
        if private_ips.is_empty() && hosts.is_empty() && !email_bulk {
            return Vec::new();
        }

        let mut parts = Vec::new();
        if !private_ips.is_empty() {
            parts.push(format!("private IP(s): {}", sample(&private_ips)));
        }
        if !hosts.is_empty() {
            parts.push(format!("internal hostname(s): {}", sample(&hosts)));
        }
        if email_bulk {
            parts.push(format!(
                "{} distinct email address(es), e.g. {}",
                emails.len(),
                sample(&emails)
            ));
        }
        let summary = parts.join("; ");

        vec![finding(
            ex,
            self.id(),
            "Internal network / contact details disclosed in response",
            self.severity(),
            Confidence::Firm,
            None,
            format!(
                "The response body leaks information about the internal \
                 environment — {summary}.\n\n\
                 Private addresses and internal hostnames reveal the internal \
                 network layout (useful for SSRF/pivoting), and a bulk list of \
                 email addresses can seed phishing or credential-stuffing.\n\n\
                 **Remediation:** strip internal addresses, hostnames and \
                 debug/config dumps from responses, and avoid returning full \
                 contact lists to unauthenticated clients."
            ),
            evidence(ex, format!("Disclosed: {summary}")),
        )]
    }
}

/// Join up to three items for compact evidence/detail.
fn sample(items: &[String]) -> String {
    let shown: Vec<&str> = items.iter().take(3).map(String::as_str).collect();
    let mut s = shown.join(", ");
    if items.len() > shown.len() {
        s.push_str(", …");
    }
    s
}

/// Flags a `WWW-Authenticate` header whose `realm` (or other parameters) leaks
/// implementation detail — an internal hostname/IP, a path, or a product/version
/// — rather than a generic label.
pub struct VerboseWwwAuthenticate;

impl PassiveCheck for VerboseWwwAuthenticate {
    fn id(&self) -> &'static str {
        "info.verbose_www_authenticate"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "WWW-Authenticate header realm leaks implementation detail"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !has_response(ex) {
            return Vec::new();
        }
        let Some(value) = ex.resp_header("WWW-Authenticate") else {
            return Vec::new();
        };
        // Extract the realm value, if quoted.
        static REALM: OnceLock<Regex> = OnceLock::new();
        let realm_re = REALM
            .get_or_init(|| Regex::new(r#"(?i)realm\s*=\s*"([^"]*)""#).expect("valid realm regex"));
        let realm = realm_re
            .captures(value)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str());

        // A realm that carries a hostname/IP (`.`/digits), a path (`/`,`\`), a
        // port (`:`) or a version is revealing; a plain word is not.
        let revealing = realm.is_some_and(|r| {
            r.chars()
                .any(|c| c.is_ascii_digit() || matches!(c, '.' | '/' | '\\' | ':' | '@'))
        });
        if !revealing {
            return Vec::new();
        }
        let realm = realm.unwrap_or("");
        vec![finding(
            ex,
            self.id(),
            "Verbose WWW-Authenticate realm",
            self.severity(),
            Confidence::Firm,
            Some("header:WWW-Authenticate".to_string()),
            format!(
                "The `WWW-Authenticate` response header exposed a revealing realm \
                 (`{realm}`).\n\n\
                 Realms that embed an internal hostname, IP address, path or \
                 product version help an attacker fingerprint the backend and \
                 its internal naming.\n\n\
                 **Remediation:** use a generic, non-descriptive realm label and \
                 keep internal identifiers out of authentication challenges."
            ),
            evidence(ex, format!("WWW-Authenticate: {value}")),
        )]
    }
}
