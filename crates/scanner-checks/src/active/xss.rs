//! Reflected cross-site scripting.
//!
//! Inject a breakout payload carrying a per-request random token and look for
//! the *exact, unescaped* payload in the response body. The token keeps the
//! match specific to our own injection (no false positive from a page that
//! happens to contain `<svg>`), and requiring the breakout characters
//! (`"`, `<`, `>`) to survive un-encoded is what distinguishes a reflection
//! that executes from one the server HTML-escaped. The response must also be a
//! type browsers render as markup; the same bytes in `text/plain` or JSON are
//! inert.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{body_slice, finding, response_header};

/// Reflected XSS: an unescaped marker echoed back in the response body.
pub struct ReflectedXss;

#[async_trait]
impl ActiveCheck for ReflectedXss {
    fn id(&self) -> &'static str {
        "xss.reflected"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Reflected cross-site scripting: an injected marker is echoed unescaped into the response"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(point.kind, PointKind::Query | PointKind::Form)
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        // A fresh token per attempt makes the needle unique to this request.
        let marker = format!("artxss{}\"><svg/onload=1>", token());
        let resp = match ctx.send_mutated(point, &marker).await {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        let body = String::from_utf8_lossy(body_slice(&resp.raw));
        if body.contains(&marker) && renders_as_markup(&resp.raw) {
            return vec![finding(
                ctx,
                point,
                self.id(),
                "Reflected cross-site scripting",
                self.severity(),
                Confidence::Certain,
                "The value injected at this insertion point is reflected into the response \
                 without HTML-encoding, so an attacker-supplied `<svg/onload=...>` payload \
                 executes in the victim's browser. Encode output for the HTML context (or \
                 apply a strict Content-Security-Policy) to remediate."
                    .to_string(),
                format!("payload `{marker}` appeared verbatim (unescaped) in the response body"),
            )];
        }
        Vec::new()
    }
}

/// Whether a browser would parse the response body as HTML or XML. A missing or
/// malformed `Content-Type` is sniffed, so it counts.
fn renders_as_markup(raw: &[u8]) -> bool {
    let content_type = response_header(raw, "content-type").unwrap_or_default();
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    !essence.contains('/')
        || matches!(
            essence.as_str(),
            "text/html" | "text/xml" | "application/xml"
        )
        || essence.ends_with("+xml")
}

/// A short, URL-safe pseudo-random hex token. Combines a monotonic counter with
/// the wall clock so concurrent jobs within the same nanosecond still differ.
fn token() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    format!("{:x}", nanos ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_content_types() {
        let renders = |ct: &str| {
            renders_as_markup(format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n\r\n").as_bytes())
        };
        for ct in [
            "text/html",
            "Text/HTML; charset=utf-8",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/xml",
            "",
        ] {
            assert!(renders(ct), "{ct}");
        }
        for ct in [
            "text/plain; charset=utf-8",
            "application/json",
            "text/javascript",
            "text/css",
        ] {
            assert!(!renders(ct), "{ct}");
        }
        assert!(renders_as_markup(b"HTTP/1.1 200 OK\r\n\r\n<p>"));
    }
}
