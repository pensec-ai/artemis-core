//! Server-side request forgery (SSRF).
//!
//! Point a URL-bearing parameter at well-known internal services — the cloud
//! instance-metadata endpoints (`169.254.169.254`, `metadata.google.internal`)
//! — and look for their unmistakable response signatures in the body. If the
//! server fetched the URL on our behalf and returned the metadata, it is
//! proxying attacker-controlled requests into the internal network.
//!
//! This is the response-based variant: the [`ActiveCtx`] exposes no
//! out-of-band collaborator channel, so detection relies on a fetched internal
//! resource surfacing in the response. It cannot see blind SSRF (where the
//! fetched body is discarded), which an OAST channel would catch.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;
use regex::Regex;
use std::sync::LazyLock;

use super::{body_slice, echo::new_signature, finding};

/// Internal URLs we try to make the server fetch; the first that discloses a
/// metadata response wins.
const PAYLOADS: &[&str] = &[
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://metadata.google.internal/computeMetadata/v1/",
];

/// Signatures that only appear when a cloud metadata service actually
/// answered: the AWS metadata index listing, an IAM credentials document, and
/// GCP's rejection of a request without its `Metadata-Flavor` header. None may
/// occur in [`PAYLOADS`], or a stored or reflected URL would match. Joined into
/// one alternation compiled once.
const SIGNATURES: &[&str] = &[
    "ami-id",
    "instance-identity",
    r#""AccessKeyId""#,
    "Metadata-Flavor",
];

static SIGNATURE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&SIGNATURES.join("|")).expect("ssrf signatures compile"));

/// SSRF: a URL parameter makes the server fetch an internal resource.
pub struct BasicSsrf;

#[async_trait]
impl ActiveCheck for BasicSsrf {
    fn id(&self) -> &'static str {
        "ssrf.basic"
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn description(&self) -> &'static str {
        "SSRF: a URL parameter makes the server fetch an attacker-chosen internal resource"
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
            let body = body_slice(&resp.raw);
            if let Some(signature) = new_signature(ctx, &SIGNATURE_RE, body, payload).await {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "Server-side request forgery (SSRF)",
                    self.severity(),
                    Confidence::Firm,
                    "A URL supplied at this insertion point caused the server to fetch an internal \
                     resource and return its contents: a request aimed at the cloud instance \
                     metadata service came back with a metadata response. An attacker can pivot \
                     into the internal network and steal instance credentials. Validate outbound \
                     URLs against a strict allow-list and block link-local / private ranges."
                        .to_string(),
                    format!(
                        "payload `{payload}` surfaced the internal-service signature `{signature}`"
                    ),
                )];
            }
        }
        Vec::new()
    }
}

/// Blind / out-of-band SSRF.
///
/// The response-based [`BasicSsrf`] only catches SSRF where the fetched body
/// surfaces in the response. Many sinks discard the body (a webhook, a
/// thumbnailer, a URL previewer), so the only signal is the server reaching out.
/// This check arms the OAST channel ([`ActiveCtx::oast_arm`]), points a
/// URL-bearing insertion point at the minted callback URL (and its bare host as
/// a second attempt), and files **no** in-band finding: the driver's post-scan
/// correlation pass creates a confirmed finding if and only if the server calls
/// back. That makes it a zero-false-positive check.
///
/// With no OAST channel configured, `oast_arm` returns `None` and the check
/// cleanly does nothing. Under the shipped `LocalOnly` collaborator the callback
/// URL points at a loopback listener, so same-host HTTP callbacks ARE caught;
/// external DNS-only callbacks are not observable and simply won't fire — an
/// honest degrade, never a fabricated finding.
pub struct BlindSsrf;

#[async_trait]
impl ActiveCheck for BlindSsrf {
    fn id(&self) -> &'static str {
        "ssrf.blind"
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn description(&self) -> &'static str {
        "Blind/out-of-band SSRF: a URL parameter makes the server call an attacker-controlled host, confirmed via an OAST callback"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::JsonField
        )
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        let Some(payload) = ctx.oast_arm(
            self.id(),
            self.severity(),
            "Blind/out-of-band SSRF",
            "A URL supplied at this insertion point caused the server to issue an out-of-band \
             request to an attacker-controlled host — confirmed by a collaborator callback carrying \
             the unique payload id. The response body need never surface for this to be exploitable: \
             an attacker can reach internal services, cloud metadata endpoints, and otherwise \
             unroutable hosts through the server. Validate outbound URLs against a strict allow-list \
             and block link-local / private ranges.",
            point,
        ) else {
            // No OAST channel: nothing to confirm against. Skip silently.
            return Vec::new();
        };

        // Point the sink at the full callback URL, then at the bare host (some
        // sinks take a hostname rather than a URL). A finding is filed by the
        // driver's correlation pass on callback, not here.
        let _ = ctx.send_mutated(point, &payload.http_url).await;
        let _ = ctx.send_mutated(point, &payload.host).await;
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_do_not_match_signatures() {
        for payload in PAYLOADS {
            assert!(!SIGNATURE_RE.is_match(payload), "{payload}");
        }
    }
}
