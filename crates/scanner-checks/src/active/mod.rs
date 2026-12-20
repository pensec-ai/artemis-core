//! Active checks. Each is an [`artemis_scanner::ActiveCheck`] impl filed under a
//! submodule here and wired into [`register`]. A check is handed an
//! [`ActiveCtx`] (its only route to the network, so every request is
//! scope-gated and tagged as scanner traffic) and a single [`InsertionPoint`].
//!
//! Every check is defensive: a failed send (connection error, timeout,
//! out-of-scope) yields no finding rather than panicking.

pub mod cmdi;
pub mod crlf;
mod echo;
pub mod graphql;
pub mod host_header;
pub mod injection;
pub mod jwt;
pub mod redirect;
pub mod sqli;
pub mod ssrf;
pub mod ssti;
pub mod traversal;
pub mod xss;
pub mod xxe;

use artemis_scanner::{
    ActiveCtx, ActiveRegistry, Confidence, Evidence, InsertionPoint, NewFinding, Severity,
};

/// Number of active checks [`register`] installs. Kept in sync with the
/// `reg.register(...)` calls below; a test asserts the registry length matches.
pub const COUNT: usize = 20;

/// Register all built-in active checks onto `reg`.
pub fn register(reg: &mut ActiveRegistry) {
    // Classic in-band injection core.
    reg.register(xss::ReflectedXss);
    reg.register(sqli::ErrorBasedSqli);
    reg.register(sqli::BooleanBasedSqli);
    reg.register(sqli::TimeBasedSqli);
    reg.register(traversal::PathTraversal);
    reg.register(cmdi::BasicCommandInjection);
    reg.register(cmdi::TimeBasedCommandInjection);
    reg.register(redirect::OpenRedirect);
    reg.register(ssti::TemplateInjection);
    reg.register(crlf::CrlfInjection);
    // Datastore / query-language injection families.
    reg.register(injection::NoSqlInjection);
    reg.register(injection::LdapInjection);
    reg.register(injection::XPathInjection);
    // XML, GraphQL, auth, host-routing, and SSRF (response-based + blind).
    reg.register(xxe::Xxe);
    reg.register(graphql::GraphqlIntrospection);
    reg.register(jwt::JwtFlaws);
    reg.register(host_header::HostHeaderInjection);
    reg.register(ssrf::BasicSsrf);
    reg.register(ssrf::BlindSsrf);
    // Out-of-band blind command injection.
    reg.register(cmdi::BlindCommandInjection);
}

// ---------------------------------------------------------------------------
// Timing oracle (shared by the time-based blind injection checks)
// ---------------------------------------------------------------------------

/// Sleep duration the time-based payloads request, in seconds. Kept well under
/// the 20s per-request timeout so a confirmed delay never trips the timeout.
pub(crate) const TIMING_SLEEP_SECS: u64 = 5;

/// Minimum extra latency (ms) over baseline a sleep payload must add to count as
/// a hit: 0.8 × the requested sleep, leaving headroom for network/engine jitter.
pub(crate) const TIMING_THRESHOLD_MS: u32 = 4000;

/// A conservative baseline latency: the larger of two unmodified-seed samples,
/// so a single fast sample can't make an ordinary slow response look like a
/// sleep. `None` if either baseline send failed.
pub(crate) async fn timing_baseline(ctx: &ActiveCtx) -> Option<u32> {
    let a = ctx.send_baseline().await.ok()?.latency_ms;
    let b = ctx.send_baseline().await.ok()?.latency_ms;
    Some(a.max(b))
}

/// Confirm a time-based injection: inject `payload` at `point` and require the
/// round-trip to exceed `baseline + TIMING_THRESHOLD_MS` on **two** independent
/// probes. Two chance jitter spikes of sleep size are vanishingly unlikely, so
/// requiring both guards against a one-off slow response. Returns the two
/// confirming latencies, or `None` if either probe failed or came back fast.
pub(crate) async fn timing_confirm(
    ctx: &ActiveCtx,
    point: &InsertionPoint,
    payload: &str,
    baseline: u32,
) -> Option<(u32, u32)> {
    let floor = baseline.saturating_add(TIMING_THRESHOLD_MS);
    let first = ctx.send_mutated(point, payload).await.ok()?.latency_ms;
    if first < floor {
        return None;
    }
    // One confirming re-probe: only paid when the first probe already looked
    // like a hit, so a non-vulnerable target never sleeps twice.
    let second = ctx.send_mutated(point, payload).await.ok()?.latency_ms;
    if second < floor {
        return None;
    }
    Some((first, second))
}

/// Assemble a [`NewFinding`] with the fields every active check shares, filled
/// from the context: `scheme`/`host`/`port` from the connection, `path` from
/// the seed target (query stripped), `insertion_point` from the point label,
/// and `source` set to `"scanner"`. The check supplies the vulnerability-level
/// fields plus a single evidence note describing the payload and the match.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finding(
    ctx: &ActiveCtx,
    point: &InsertionPoint,
    rule_id: &str,
    name: &str,
    severity: Severity,
    confidence: Confidence,
    detail: String,
    evidence_note: String,
) -> NewFinding {
    // The template target is `path[?query]`; findings store the path only.
    let path = ctx
        .template()
        .target
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    NewFinding {
        rule_id: rule_id.to_string(),
        name: name.to_string(),
        severity,
        confidence,
        scheme: ctx.scheme.clone(),
        host: ctx.host.clone(),
        port: ctx.port,
        path,
        insertion_point: Some(point.label()),
        detail,
        evidence: vec![Evidence {
            note: evidence_note,
            ..Default::default()
        }],
        source: "scanner".to_string(),
    }
}

/// The response body — everything after the first `CRLFCRLF` — as a slice of
/// the raw buffer. Falls back to the whole buffer if no header terminator is
/// found (the differential checks only care about a length, so a sane fallback
/// is enough).
pub(crate) fn body_slice(raw: &[u8]) -> &[u8] {
    match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => &raw[p + 4..],
        None => raw,
    }
}

/// Extract the value of the first response header named `name` (case-insensitive)
/// from a raw HTTP/1.1 response, searching only the header block. Matching a
/// *parsed* header line — not a raw substring — is what lets the CRLF check
/// tell a genuine response split apart from a value that merely contains the
/// marker bytes.
pub(crate) fn response_header(raw: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or("");
    // Skip the status line, then scan header lines for a name match.
    head.split("\r\n").skip(1).find_map(|line| {
        let (hname, value) = line.split_once(':')?;
        hname
            .trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

/// Extract the value of the first `Location` response header.
pub(crate) fn location_header(raw: &[u8]) -> Option<String> {
    response_header(raw, "location")
}

/// Whether a browser following `location` lands on `host` or a subdomain of it.
/// Only the URL authority counts: `/login?next=https://host/` stays on-site.
/// Follows WHATWG parsing where it matters for redirects: tabs are dropped, `\`
/// equals `/`, and any number of slashes may follow the scheme.
pub(crate) fn location_targets(location: &str, host: &str) -> bool {
    let url = location
        .trim()
        .replace(['\t', '\r', '\n'], "")
        .replace('\\', "/")
        .to_ascii_lowercase();
    let rest = match url.strip_prefix("https:").or(url.strip_prefix("http:")) {
        Some(rest) => rest,
        None if url.starts_with("//") => &url,
        None => return false,
    };
    let authority = rest
        .trim_start_matches('/')
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let target = host_port.split(':').next().unwrap_or("");
    target
        .strip_suffix(host)
        .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
}

/// Two response bodies count as "the same size bucket" when they are within
/// 16 bytes or within 10% of the larger. Deliberately coarse: a real page has
/// per-request jitter (timestamps, tokens), and the boolean-differential checks
/// only need to tell a present result set apart from an absent one.
pub(crate) fn similar_len(a: usize, b: usize) -> bool {
    let diff = a.abs_diff(b);
    diff <= 16 || diff * 10 <= a.max(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_targets_resolves_the_authority() {
        for off_site in [
            "https://evil.example/",
            "//evil.example",
            "///evil.example/",
            "/\\evil.example/",
            "https:evil.example",
            "https:/evil.example",
            "/\t//evil.example/",
            "https://localhost@evil.example/",
            "HTTPS://www.Evil.Example:8443/x",
        ] {
            assert!(location_targets(off_site, "evil.example"), "{off_site}");
        }
        for on_site in [
            "/login?next=https://evil.example/",
            "https://app.test/login?next=https%3A%2F%2Fevil.example%2F",
            "https://app.test/r/https://evil.example/",
            "https://app.test?x=@evil.example",
            "/%2f/evil.example/",
            "evil.example",
            "https://notevil.example/",
            "https://evil.example.app.test/",
        ] {
            assert!(!location_targets(on_site, "evil.example"), "{on_site}");
        }
    }
}
