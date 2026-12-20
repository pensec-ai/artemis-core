//! Open redirect.
//!
//! Set the insertion point to an attacker-controlled external destination and
//! check whether the server answers with a 3xx whose `Location` points at that
//! external host. A spread of break-out forms is tried — absolute, scheme-less,
//! scheme-relative (`//evil`), backslash (`/\evil`), userinfo (`@evil`), and a
//! leading-whitespace/tab variant — because filters commonly block one spelling
//! but normalise another into an off-site redirect. Query, form, and path-segment
//! points are all covered.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;

use super::{finding, location_header, location_targets};

/// The external host we try to redirect to; a `Location` pointing here is proof.
const EVIL_HOST: &str = "evil.example";

/// Redirect payloads, from the plainest to the filter-evading. Each aims to make
/// the browser navigate to `evil.example`:
/// * absolute and scheme-relative are the classic forms,
/// * `/\evil` and `/%2f/evil` exploit backslash / encoded-slash normalisation,
/// * `https:evil` (no slashes) and `@evil` (treated as userinfo when prefixed)
///   defeat naive "starts with http" or "contains //" filters,
/// * the leading-tab form slips past a trim-then-prefix check.
const PAYLOADS: &[&str] = &[
    "https://evil.example/",
    "//evil.example/",
    "/\\evil.example/",
    "https:evil.example",
    "https:/evil.example",
    "/%2f/evil.example/",
    "\t//evil.example/",
    "https://localhost@evil.example/",
];

/// Open redirect: a parameter controls the target of a 3xx redirect.
pub struct OpenRedirect;

#[async_trait]
impl ActiveCheck for OpenRedirect {
    fn id(&self) -> &'static str {
        "redirect.open"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &'static str {
        "Open redirect: a parameter controls the target of a 3xx Location redirect"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::PathSegment
        )
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        for payload in PAYLOADS {
            let resp = match ctx.send_mutated(point, payload).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            if !(300..400).contains(&resp.status) {
                continue;
            }
            let Some(location) = location_header(&resp.raw) else {
                continue;
            };
            if location_targets(&location, EVIL_HOST) {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "Open redirect",
                    self.severity(),
                    Confidence::Firm,
                    "This parameter controls the destination of a redirect: a request with an \
                     external URL produced a 3xx response whose `Location` pointed off-site. \
                     Attackers abuse open redirects for phishing and to bypass allow-list checks. \
                     Redirect only to a fixed allow-list of same-origin paths to remediate."
                        .to_string(),
                    format!(
                        "payload `{payload}` produced HTTP {} with Location: {location}",
                        resp.status
                    ),
                )];
            }
        }
        Vec::new()
    }
}
