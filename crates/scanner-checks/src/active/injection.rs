//! Datastore / query-language injection families: NoSQL (MongoDB), LDAP, and
//! XPath. All three reuse the two oracles already proven for SQL injection —
//! an **error-signature** match and a **boolean differential** (a condition that
//! tracks the baseline paired with one that diverges) — with per-engine payloads
//! and error patterns. See [`BooleanBasedSqli`](super::sqli::BooleanBasedSqli)
//! for the shape these copy.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;
use regex::Regex;
use std::sync::LazyLock;

use super::{
    body_slice,
    echo::{len_without_echo, new_signature},
    finding, similar_len,
};

/// One engine family's probes: a regex of error signatures, the syntax-breaking
/// payloads to provoke them, and a boolean (TRUE, FALSE) differential pair where
/// `{b}` is replaced by the point's current value.
struct Family {
    rule_id: &'static str,
    name: &'static str,
    error_re: &'static LazyLock<Regex>,
    /// Payloads that break the query's syntax to surface an engine error.
    breakers: &'static [&'static str],
    /// Boolean pairs: `(true_template, false_template)`, `{b}` = current value.
    boolean_pairs: &'static [(&'static str, &'static str)],
    error_detail: &'static str,
    boolean_detail: &'static str,
}

impl Family {
    /// Run the error path, then the boolean path, returning the first finding.
    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        // --- Error-signature path ---------------------------------------
        for breaker in self.breakers {
            let payload = breaker.replace("{b}", &point.value);
            let resp = match ctx.send_mutated(point, &payload).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let body = body_slice(&resp.raw);
            if let Some(signature) = new_signature(ctx, self.error_re, body, &payload).await {
                return vec![finding(
                    ctx,
                    point,
                    self.rule_id,
                    self.name,
                    Severity::High,
                    Confidence::Firm,
                    self.error_detail.to_string(),
                    format!("payload `{payload}` surfaced the error signature `{signature}`"),
                )];
            }
        }

        // --- Boolean-differential path ----------------------------------
        let baseline = match ctx.send_baseline().await {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        let b = body_slice(&baseline.raw).len();
        for (true_tpl, false_tpl) in self.boolean_pairs {
            let true_payload = true_tpl.replace("{b}", &point.value);
            let false_payload = false_tpl.replace("{b}", &point.value);
            let truthy = match ctx.send_mutated(point, &true_payload).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let falsy = match ctx.send_mutated(point, &false_payload).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            // The pairs can differ in length once encoded, so echoes are
            // discounted before comparing sizes.
            let t = len_without_echo(&truthy.raw, &true_payload, &point.value);
            let f = len_without_echo(&falsy.raw, &false_payload, &point.value);
            // Same asymmetry the SQL boolean check relies on: a TRUE condition
            // that tracks the baseline while a FALSE one clearly diverges is the
            // fingerprint of the value steering the query.
            if similar_len(t, b) && !similar_len(f, b) {
                return vec![finding(
                    ctx,
                    point,
                    self.rule_id,
                    self.name,
                    Severity::High,
                    Confidence::Firm,
                    self.boolean_detail.to_string(),
                    format!(
                        "baseline body {b} B; TRUE (`{true_payload}`) {t} B tracks baseline; \
                         FALSE (`{false_payload}`) {f} B diverges"
                    ),
                )];
            }
        }
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// NoSQL (MongoDB)
// ---------------------------------------------------------------------------

// `$where` alone is not a signature: the second breaker contains it.
static NOSQL_ERR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "MongoError|MongoServerError|BSONError|E11000|MongoParseError|\
         unknown (?:top level )?operator: \\$|\\$where (?:is )?not allowed in this|\
         unexpected token|failed to parse|SyntaxError: ",
    )
    .expect("nosql error signatures compile")
});

/// NoSQL (MongoDB) injection: operator / `$where`-JavaScript break-outs.
pub struct NoSqlInjection;

#[async_trait]
impl ActiveCheck for NoSqlInjection {
    fn id(&self) -> &'static str {
        "nosql.injection"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn description(&self) -> &'static str {
        "NoSQL (MongoDB) injection: operator or $where-JavaScript break-out in a query value"
    }
    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::JsonField
        )
    }
    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        Family {
            rule_id: self.id(),
            name: "NoSQL injection (MongoDB)",
            error_re: &NOSQL_ERR,
            breakers: &["{b}'\"`{;$", "{b}', $where: '1'=='1"],
            boolean_pairs: &[
                ("{b}' || '1'=='1", "{b}' && '1'=='2"),
                ("{b}';return true;var x='", "{b}';return false;var x='"),
                ("{b}\" || \"1\"==\"1", "{b}\" && \"1\"==\"2"),
            ],
            error_detail:
                "A MongoDB query payload at this insertion point provoked a database/parse error, \
                 so the value reaches a NoSQL query without being safely encoded. Treat user input \
                 as data (typed query operators / parameterised queries), never splice it into a \
                 query string or a `$where` JavaScript expression.",
            boolean_detail:
                "A NoSQL tautology injected here produced a response matching the baseline while a \
                 contradiction diverged, so the value is steering a MongoDB query (operator or \
                 `$where` injection). Validate and type-check input and use the driver's query \
                 builder instead of building queries from strings.",
        }
        .run(ctx, point)
        .await
    }
}

// ---------------------------------------------------------------------------
// LDAP
// ---------------------------------------------------------------------------

static LDAP_ERR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "LDAPException|javax\\.naming\\.NamingException|com\\.sun\\.jndi\\.ldap|\
         LDAP: error code|invalid DN syntax|Bad search filter|\
         InvalidSearchFilterException|ldap_search",
    )
    .expect("ldap error signatures compile")
});

/// LDAP injection: search-filter break-out.
pub struct LdapInjection;

#[async_trait]
impl ActiveCheck for LdapInjection {
    fn id(&self) -> &'static str {
        "ldap.injection"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn description(&self) -> &'static str {
        "LDAP injection: a value breaks out of a search filter"
    }
    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::JsonField
        )
    }
    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        Family {
            rule_id: self.id(),
            name: "LDAP injection",
            error_re: &LDAP_ERR,
            // An unbalanced paren / lone metacharacter breaks the filter syntax.
            breakers: &["{b})(|(", "{b}*)(|(uid=*", "{b})%00"],
            // TRUE closes the filter with an always-match OR; FALSE with an
            // always-fail AND-NOT, so TRUE tracks "found" and FALSE empties out.
            boolean_pairs: &[
                ("{b})(|(uid=*)", "{b})(!(uid=*))"),
                ("{b}*)(|(objectclass=*)", "{b})(!(objectclass=*))"),
            ],
            error_detail:
                "An LDAP filter metacharacter at this insertion point provoked a directory error, \
                 so the value is concatenated into a search filter unescaped. Escape filter \
                 special characters per RFC 4515 (or use a parameterised filter API).",
            boolean_detail:
                "An always-true LDAP filter clause injected here tracked the baseline while an \
                 always-false clause emptied the result, so the value steers the directory search \
                 filter. Escape filter metacharacters / use a safe filter builder to remediate.",
        }
        .run(ctx, point)
        .await
    }
}

// ---------------------------------------------------------------------------
// XPath
// ---------------------------------------------------------------------------

static XPATH_ERR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "XPathException|XPathEvalError|SimpleXMLElement::xpath|xmlXPathEval|\
         Expression must evaluate to a node-set|A closing bracket expected|\
         Invalid expression|MS\\.Internal\\.Xml|System\\.Xml\\.XPath",
    )
    .expect("xpath error signatures compile")
});

/// XPath injection: a value breaks out of an XPath expression.
pub struct XPathInjection;

#[async_trait]
impl ActiveCheck for XPathInjection {
    fn id(&self) -> &'static str {
        "xpath.injection"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn description(&self) -> &'static str {
        "XPath injection: a value breaks out of an XPath query over an XML store"
    }
    fn wants(&self, point: &InsertionPoint) -> bool {
        matches!(
            point.kind,
            PointKind::Query | PointKind::Form | PointKind::JsonField
        )
    }
    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        Family {
            rule_id: self.id(),
            name: "XPath injection",
            error_re: &XPATH_ERR,
            breakers: &["{b}'\"", "{b}']", "{b}' or count(/*)=1 or '"],
            boolean_pairs: &[
                ("{b}' or '1'='1", "{b}' or '1'='2"),
                ("{b}' or 'a'='a", "{b}' and 'a'='b"),
            ],
            error_detail:
                "An XPath metacharacter at this insertion point provoked an XPath evaluation \
                 error, so the value is spliced into an XPath query unescaped. An attacker can \
                 rewrite the query to read arbitrary nodes (authentication bypass, data \
                 disclosure). Use parameterised XPath / variable binding instead of string \
                 concatenation.",
            boolean_detail:
                "An XPath tautology injected here produced a response matching the baseline while \
                 a contradiction diverged, so the value steers an XPath query over an XML store. \
                 Use variable binding / a parameterised XPath API to remediate.",
        }
        .run(ctx, point)
        .await
    }
}
