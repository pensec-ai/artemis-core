//! OS command injection.
//!
//! Inject a shell command that echoes an *evaluated* arithmetic marker
//! (`echo artcmd$((7*7))`) behind several metacharacters (`;`, `|`, backticks).
//! If the response contains `artcmd49` — the arithmetic having been evaluated
//! by a shell — the input reached a command interpreter. A server that merely
//! echoes the input literally returns `artcmd$((7*7))`, which does not match.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;

use super::{finding, timing_baseline, timing_confirm, TIMING_SLEEP_SECS};

/// The evaluated marker we expect in the response (`7*7` == 49).
const EVALUATED_MARKER: &str = "artcmd49";

/// Injection payloads: the marker reached via a command separator, a pipe, and
/// command substitution. The first that produces the evaluated marker wins.
const PAYLOADS: &[&str] = &[
    "; echo artcmd$((7*7))",
    "| echo artcmd$((7*7))",
    "`echo artcmd$((7*7))`",
];

/// Basic OS command injection via shell metacharacters.
pub struct BasicCommandInjection;

#[async_trait]
impl ActiveCheck for BasicCommandInjection {
    fn id(&self) -> &'static str {
        "cmdi.basic"
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn description(&self) -> &'static str {
        "OS command injection: an injected shell command is evaluated by the server"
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
                    "OS command injection",
                    self.severity(),
                    Confidence::Firm,
                    "A payload injected at this insertion point caused the server to evaluate a \
                     shell command (`echo artcmd$((7*7))` produced `artcmd49`), so attacker input \
                     reaches an OS command interpreter. Avoid shelling out with untrusted input; \
                     use an argument-vector API with no shell, or strictly allow-list values."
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

/// Time-based blind OS command injection.
///
/// When the command output never surfaces in the response, inject a `sleep` and
/// measure: a value that reaches a shell lets `; sleep 5` (and friends) delay
/// the response. Fires only on a reliable ~[`TIMING_SLEEP_SECS`] delay over a
/// two-sample baseline, confirmed twice (see [`super::timing_confirm`]).
pub struct TimeBasedCommandInjection;

/// Sleep payloads reached via each common shell separator / substitution. `{b}`
/// is the point's current value, so we append to whatever command the value is
/// embedded in.
const SLEEP_TEMPLATES: &[&str] = &[
    "{b}; sleep 5",
    "{b}| sleep 5",
    "{b}& sleep 5",
    "{b}&& sleep 5",
    "{b}$(sleep 5)",
    "{b}`sleep 5`",
    "{b}\nsleep 5",
];

#[async_trait]
impl ActiveCheck for TimeBasedCommandInjection {
    fn id(&self) -> &'static str {
        "cmdi.time_based"
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn description(&self) -> &'static str {
        "Time-based blind OS command injection: an injected `sleep` delays the response"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        // Timing probes are expensive, so keep to value-bearing points.
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::JsonField
        )
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        let Some(baseline) = timing_baseline(ctx).await else {
            return Vec::new();
        };
        for template in SLEEP_TEMPLATES {
            let payload = template.replace("{b}", &point.value);
            if let Some((h1, h2)) = timing_confirm(ctx, point, &payload, baseline).await {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "OS command injection (time-based blind)",
                    self.severity(),
                    Confidence::Firm,
                    "A shell `sleep` injected at this insertion point made the server respond \
                     several seconds slower than baseline, on two independent probes, so attacker \
                     input reaches an OS command interpreter even though no command output surfaces. \
                     Avoid shelling out with untrusted input; use an argument-vector API with no \
                     shell, or strictly allow-list values."
                        .to_string(),
                    format!(
                        "baseline {baseline} ms; `{payload}` delayed the response to {h1} ms then \
                         {h2} ms (>= {TIMING_SLEEP_SECS}s sleep confirmed twice)"
                    ),
                )];
            }
        }
        Vec::new()
    }
}

/// Blind / out-of-band OS command injection.
///
/// Many command sinks neither echo output nor change timing predictably, but a
/// shelled-out `curl`/`nslookup` to an attacker host is observable out-of-band.
/// This arms the OAST channel and injects the minted callback URL inside several
/// command contexts (`;curl URL`, `$(curl URL)`, `` `curl URL` ``, `|curl URL`,
/// `nslookup HOST`). It files **no** in-band finding: the driver's correlation
/// pass confirms it on callback, making the check zero-false-positive.
///
/// With no OAST channel `oast_arm` returns `None` and the check does nothing.
/// Under the shipped `LocalOnly` collaborator the `curl URL` variants hit the
/// loopback listener and fire; the DNS-only `nslookup HOST` variant is simply
/// not observable there (an honest degrade), but works against a real
/// collaborator unchanged.
pub struct BlindCommandInjection;

#[async_trait]
impl ActiveCheck for BlindCommandInjection {
    fn id(&self) -> &'static str {
        "cmdi.blind"
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn description(&self) -> &'static str {
        "Blind/out-of-band OS command injection: a shelled-out request to an attacker host, confirmed via an OAST callback"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::Header | PointKind::JsonField
        )
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        let Some(payload) = ctx.oast_arm(
            self.id(),
            self.severity(),
            "Blind/out-of-band OS command injection",
            "A command-injection payload at this insertion point caused the server to issue an \
             out-of-band request (a shelled-out `curl`/`nslookup`) to an attacker-controlled host — \
             confirmed by a collaborator callback carrying the unique payload id. No command output \
             need ever surface: the server is executing attacker-supplied shell commands. Avoid \
             shelling out with untrusted input; use an argument-vector API with no shell, or \
             strictly allow-list values.",
            point,
        ) else {
            return Vec::new();
        };

        // URL-shaped sinks: the minted callback URL inside each shell context.
        let url = &payload.http_url;
        let url_payloads = [
            format!("; curl {url}"),
            format!("| curl {url}"),
            format!("$(curl {url})"),
            format!("`curl {url}`"),
            format!("& curl {url}"),
            format!("; wget -qO- {url}"),
        ];
        for p in &url_payloads {
            let _ = ctx.send_mutated(point, p).await;
        }
        // Hostname-shaped sink: a DNS lookup of the bare callback host (only
        // observable with a DNS-capable collaborator).
        let _ = ctx
            .send_mutated(point, &format!("; nslookup {}", payload.host))
            .await;

        Vec::new()
    }
}
