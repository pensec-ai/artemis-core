//! SQL injection: an error-based check and a boolean-based blind check.
//!
//! * [`ErrorBasedSqli`] injects a lone single quote and matches well-known
//!   database error signatures in the response.
//! * [`BooleanBasedSqli`] is a differential check: it compares the responses to
//!   a tautology (`' AND '1'='1`) and a contradiction (`' AND '1'='2`) against
//!   the unmodified baseline. When the TRUE response resembles the baseline but
//!   the FALSE one diverges, the input is influencing the query's logic.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;
use regex::Regex;
use std::sync::LazyLock;

use super::{
    body_slice, echo::new_signature, finding, timing_baseline, timing_confirm, TIMING_SLEEP_SECS,
};

/// Database error signatures that leak when a stray quote breaks SQL syntax.
/// `ORA-\d+` is a pattern (Oracle numbers its errors), the rest are literals;
/// they are joined into one alternation compiled once.
const SIGNATURES: &[&str] = &[
    "You have an error in your SQL syntax",
    "SQLSTATE",
    r"ORA-\d+",
    "SQLiteException",
    "unterminated quoted string",
    "PG::",
    "pq: ",
];

static SIGNATURE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&SIGNATURES.join("|")).expect("sql error signatures compile"));

/// Error-based SQL injection: a single quote provokes a database error.
pub struct ErrorBasedSqli;

#[async_trait]
impl ActiveCheck for ErrorBasedSqli {
    fn id(&self) -> &'static str {
        "sqli.error_based"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Error-based SQL injection: a single quote triggers a database error in the response"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::Cookie | PointKind::Header
        )
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        let resp = match ctx.send_mutated(point, "'").await {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        if let Some(signature) = new_signature(ctx, &SIGNATURE_RE, &resp.raw, "'").await {
            return vec![finding(
                ctx,
                point,
                self.id(),
                "SQL injection (error-based)",
                self.severity(),
                Confidence::Firm,
                "Injecting a single quote at this insertion point produced a database error, \
                 which means the value reaches a SQL query without being safely parameterised. \
                 Use parameterised queries / prepared statements to remediate."
                    .to_string(),
                format!("single-quote payload surfaced the SQL error signature `{signature}`"),
            )];
        }
        Vec::new()
    }
}

/// Boolean-based blind SQL injection: a true/false differential.
pub struct BooleanBasedSqli;

#[async_trait]
impl ActiveCheck for BooleanBasedSqli {
    fn id(&self) -> &'static str {
        "sqli.boolean_based"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Boolean-based blind SQL injection: a true condition matches the baseline while a false one diverges"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(point.kind, PointKind::Query | PointKind::Form)
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        // Prefix each injection with the point's current value so we perturb a
        // query that was already returning the baseline result.
        let base = point.value.as_str();
        let true_payload = format!("{base}' AND '1'='1");
        let false_payload = format!("{base}' AND '1'='2");

        let baseline = match ctx.send_baseline().await {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        let truthy = match ctx.send_mutated(point, &true_payload).await {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        let falsy = match ctx.send_mutated(point, &false_payload).await {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        let (b, t, f) = (
            body_slice(&baseline.raw).len(),
            body_slice(&truthy.raw).len(),
            body_slice(&falsy.raw).len(),
        );

        // Fire only when TRUE tracks the baseline but FALSE clearly does not:
        // that asymmetry is what distinguishes injection from a page that
        // simply reflects the payload (where TRUE and FALSE would differ in
        // step with each other, not with the boolean).
        if similar_len(t, b) && !similar_len(f, b) {
            return vec![finding(
                ctx,
                point,
                self.id(),
                "SQL injection (boolean-based blind)",
                self.severity(),
                Confidence::Firm,
                "A tautology (`' AND '1'='1`) injected here produced a response matching the \
                 baseline, while a contradiction (`' AND '1'='2`) produced a substantially \
                 different one. The input is steering the query's WHERE clause, so the endpoint \
                 is blind-SQL-injectable. Use parameterised queries to remediate."
                    .to_string(),
                format!(
                    "baseline body {b} B; TRUE ('1'='1') {t} B tracks baseline; FALSE ('1'='2') {f} B diverges"
                ),
            )];
        }
        Vec::new()
    }
}

/// Two response bodies count as "the same size bucket" when they are within
/// 16 bytes or within 10% of the larger. Deliberately coarse: a real page has
/// per-request jitter (timestamps, tokens), and we only need to tell a present
/// result set apart from an absent one.
fn similar_len(a: usize, b: usize) -> bool {
    let diff = a.abs_diff(b);
    diff <= 16 || diff * 10 <= a.max(b)
}

/// Time-based blind SQL injection: a differential-timing oracle.
///
/// When a target neither errors on a stray quote nor changes its response to a
/// boolean, the last resort is to make the database *sleep* and measure it. This
/// injects engine-specific delay functions (`SLEEP(5)`, `pg_sleep(5)`,
/// `WAITFOR DELAY '0:0:5'`) and fires only when the response reliably runs
/// ~[`TIMING_SLEEP_SECS`] slower than a two-sample baseline, on two confirming
/// probes — see [`super::timing_confirm`].
pub struct TimeBasedSqli;

/// Delay-function payloads across the major engines. `{b}` is replaced with the
/// point's current value so we perturb a query that already returned a result;
/// several syntaxes (string close, numeric, stacked, boolean-AND) are tried
/// because the right break-out depends on how the value is embedded.
const SLEEP_TEMPLATES: &[&str] = &[
    "{b}' AND SLEEP(5)-- -",          // MySQL/MariaDB, string context
    "{b} AND SLEEP(5)",               // MySQL/MariaDB, numeric context
    "{b}' AND pg_sleep(5)-- -",       // PostgreSQL, string context
    "{b}';SELECT pg_sleep(5)-- -",    // PostgreSQL, stacked
    "{b}';WAITFOR DELAY '0:0:5'-- -", // MSSQL, stacked
    "{b}' OR SLEEP(5)-- -",           // fallback OR form
];

#[async_trait]
impl ActiveCheck for TimeBasedSqli {
    fn id(&self) -> &'static str {
        "sqli.time_based"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Time-based blind SQL injection: an injected sleep makes the response run measurably slower"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        // Timing probes are expensive (a confirmed hit sleeps twice), so keep to
        // the value-bearing points, not every header.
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
                    "SQL injection (time-based blind)",
                    self.severity(),
                    Confidence::Firm,
                    "A SQL time-delay payload injected at this insertion point made the server \
                     respond several seconds slower than baseline, on two independent probes. The \
                     value reaches a SQL query that executes attacker-controlled logic even though \
                     the response body never changes. Use parameterised queries / prepared \
                     statements to remediate."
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
