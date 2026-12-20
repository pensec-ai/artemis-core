//! Server-side template injection (SSTI).
//!
//! Inject a marker glued to an *evaluated* arithmetic expression in several
//! template dialects (`{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`). If the
//! response contains `artssti49` — the arithmetic having been evaluated by a
//! template engine — the input is rendered as template source rather than
//! plain data. A server that merely echoes the input returns the literal
//! `artssti{{7*7}}`, which does not match.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;

use super::finding;

/// The evaluated marker we expect in the response (`7*7` == 49).
const EVALUATED_MARKER: &str = "artssti49";

/// Polyglot probes: the same marker + `7*7` wrapped in the expression syntax of
/// the major engine families (Jinja2/Twig/Angular, EL/Freemarker, Ruby/JSF,
/// ERB). The first that produces the evaluated marker wins.
const PAYLOADS: &[&str] = &[
    "artssti{{7*7}}",
    "artssti${7*7}",
    "artssti#{7*7}",
    "artssti<%= 7*7 %>",
];

/// Server-side template injection via an evaluated expression.
pub struct TemplateInjection;

#[async_trait]
impl ActiveCheck for TemplateInjection {
    fn id(&self) -> &'static str {
        "ssti.basic"
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn description(&self) -> &'static str {
        "Server-side template injection: an injected expression is evaluated by a template engine"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::Header
        )
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        for payload in PAYLOADS {
            let resp = match ctx.send_mutated(point, payload).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let body = String::from_utf8_lossy(&resp.raw);
            if body.contains(EVALUATED_MARKER) {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "Server-side template injection",
                    self.severity(),
                    Confidence::Firm,
                    "A template expression injected at this insertion point was evaluated by the \
                     server (`7*7` rendered as `49`), so attacker input is being parsed as template \
                     source. Depending on the engine this escalates to remote code execution. \
                     Never build templates from untrusted input; render user data as context \
                     values passed to a fixed, pre-compiled template instead."
                        .to_string(),
                    format!(
                        "payload `{payload}` yielded the evaluated marker `{EVALUATED_MARKER}`"
                    ),
                )];
            }
        }
        Vec::new()
    }
}
