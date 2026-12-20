//! Path traversal / local file disclosure.
//!
//! Inject `../`-style sequences aimed at `/etc/passwd` and look for the
//! unmistakable first line of that file in the response. A `....//` variant is
//! included to defeat naive single-pass `../` strippers.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;
use regex::Regex;
use std::sync::LazyLock;

use super::finding;

/// Traversal payloads tried in order; the first that discloses the file wins.
const PAYLOADS: &[&str] = &[
    "../../../../etc/passwd",
    "....//....//....//....//etc/passwd",
];

/// The `root` account line in `/etc/passwd`: `root:x:0:0:` in a normal file,
/// but the password field may be `*` or a hash, so match `root:<any>:0:0:`.
static PASSWD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"root:[^:]*:0:0:").expect("passwd signature compiles"));

/// Path traversal: a `../etc/passwd` payload discloses the file's contents.
pub struct PathTraversal;

#[async_trait]
impl ActiveCheck for PathTraversal {
    fn id(&self) -> &'static str {
        "path_traversal"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Path traversal: a `../etc/passwd` payload discloses local file contents"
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
            let body = String::from_utf8_lossy(&resp.raw);
            if PASSWD_RE.is_match(&body) {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "Path traversal / local file disclosure",
                    self.severity(),
                    Confidence::Certain,
                    "A directory-traversal payload at this insertion point returned the contents \
                     of `/etc/passwd`, so the parameter is used to build a filesystem path without \
                     canonicalisation or allow-listing. Resolve and validate paths against a fixed \
                     base directory to remediate."
                        .to_string(),
                    format!("payload `{payload}` disclosed an `/etc/passwd` root line"),
                )];
            }
        }
        Vec::new()
    }
}
