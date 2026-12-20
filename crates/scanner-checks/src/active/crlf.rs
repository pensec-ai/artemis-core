//! CRLF injection / HTTP response splitting.
//!
//! Inject an encoded `CRLF` followed by a marker header
//! (`%0d%0aX-Artemis-Inject: artcrlf`) into a reflected value. If the server
//! writes the value into a response header without stripping the newline, the
//! `CRLF` terminates the current header and the marker is parsed as a *separate*
//! response header — proof of response splitting. A server that reflects the
//! value verbatim leaves the marker buried inside one header value, so scanning
//! for it as a parsed header (not just a substring) avoids false positives.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;

use super::{finding, response_header};

/// The marker header the payload tries to smuggle into the response, and the
/// value that confirms it was parsed as its own header.
const MARKER_HEADER: &str = "X-Artemis-Inject";
const MARKER_VALUE: &str = "artcrlf";

/// Payloads carrying a raw `CRLF` ahead of the marker header. The template
/// percent-encodes these into `%0D%0A` on the wire; a vulnerable endpoint
/// decodes them back to a newline when echoing the value into a header. Both a
/// bare `CRLF` and a leading-space form (some frameworks trim a leading byte)
/// are tried.
const PAYLOADS: &[&str] = &[
    "\r\nX-Artemis-Inject: artcrlf",
    " \r\nX-Artemis-Inject: artcrlf",
];

/// CRLF injection: a reflected value controls the response header block.
pub struct CrlfInjection;

#[async_trait]
impl ActiveCheck for CrlfInjection {
    fn id(&self) -> &'static str {
        "crlf.injection"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "CRLF injection / HTTP response splitting: a value is reflected into the response headers"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(point.kind, PointKind::Query | PointKind::Form)
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        for payload in PAYLOADS {
            let resp = match ctx.send_mutated(point, payload).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            // The marker must appear as a *parsed* header, not merely somewhere
            // in the bytes: that is what separates a real split from a server
            // that reflects the still-encoded value inside one header.
            let injected =
                response_header(&resp.raw, MARKER_HEADER).is_some_and(|v| v.contains(MARKER_VALUE));
            if injected {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "CRLF injection (HTTP response splitting)",
                    self.severity(),
                    Confidence::Firm,
                    "A carriage-return/line-feed sequence injected at this insertion point was \
                     reflected into the response header block, letting an attacker add arbitrary \
                     response headers (and, by extension, split the response or poison caches). \
                     Reject or strip CR/LF characters from any value placed into a response header."
                        .to_string(),
                    format!(
                        "payload `{payload}` smuggled the header `{MARKER_HEADER}: {MARKER_VALUE}` \
                         into the response"
                    ),
                )];
            }
        }
        Vec::new()
    }
}
