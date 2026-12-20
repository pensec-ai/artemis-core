//! GraphQL introspection exposure.
//!
//! A GraphQL endpoint with introspection left on hands an attacker the entire
//! schema — every type, field, and argument — which is a reconnaissance gift and
//! an API8/API9 misconfiguration. This check runs **once per target** (it `wants`
//! only the synthetic [`PointKind::Request`]), POSTs the standard introspection
//! query to the seed path and a short list of conventional GraphQL endpoints, and
//! fires when a response returns an introspection schema document. The oracle is
//! a signature on the response (`__schema` and `queryType` as JSON keys), so
//! neither a non-GraphQL path nor one that echoes the query matches.

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, RequestTemplate,
    Severity,
};
use async_trait::async_trait;
use bytes::Bytes;
use regex::Regex;
use std::sync::LazyLock;

use super::{body_slice, finding};

/// The minimal introspection query: enough to prove introspection is enabled
/// without pulling the full (large) schema document.
const INTROSPECTION_BODY: &str =
    r#"{"query":"query IntrospectionQuery { __schema { queryType { name } types { name } } }"}"#;

/// `__schema` and, after it, `queryType` as JSON object keys. The query itself
/// has them as bare selections.
static SCHEMA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)"__schema"\s*:\s*\{.*"queryType"\s*:"#).expect("schema signature compiles")
});

/// Conventional GraphQL mount points to try in addition to the seed path. These
/// are framework defaults (Apollo, Hasura, graphql-go, …), not app-specific.
const CANDIDATE_PATHS: &[&str] = &["/graphql", "/api/graphql", "/v1/graphql", "/query"];

/// GraphQL introspection enabled.
pub struct GraphqlIntrospection;

#[async_trait]
impl ActiveCheck for GraphqlIntrospection {
    fn id(&self) -> &'static str {
        "graphql.introspection"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &'static str {
        "GraphQL introspection enabled: the full schema is disclosed via the introspection query"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        // Act once per target, not per parameter.
        point.kind == PointKind::Request
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        // The seed path first, then the conventional mount points (deduped).
        let seed_path = ctx
            .template()
            .target
            .split('?')
            .next()
            .unwrap_or("/")
            .to_string();
        let mut paths = vec![seed_path.clone()];
        for p in CANDIDATE_PATHS {
            if !paths.iter().any(|x| x == p) {
                paths.push(p.to_string());
            }
        }

        for path in &paths {
            let raw = self.introspection_request(ctx, path);
            let resp = match ctx.send(raw).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let body = String::from_utf8_lossy(body_slice(&resp.raw));
            if SCHEMA_RE.is_match(&body) {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "GraphQL introspection enabled",
                    self.severity(),
                    Confidence::Firm,
                    "The GraphQL endpoint answered the introspection query with its schema, \
                     disclosing every type, field, and argument. This hands attackers a complete \
                     map of the API for crafting further attacks. Disable introspection in \
                     production (or gate it behind authentication)."
                        .to_string(),
                    format!("introspection query to `{path}` returned a `__schema` document"),
                )];
            }
        }
        Vec::new()
    }
}

impl GraphqlIntrospection {
    /// Build a byte-exact `POST <path>` carrying the introspection query as JSON.
    /// Reuses the seed's `Host` header so the request is well-formed; everything
    /// else is set for a JSON GraphQL POST.
    fn introspection_request(&self, ctx: &ActiveCtx, path: &str) -> Bytes {
        let host = ctx
            .template()
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| format!("{}:{}", ctx.host, ctx.port));
        let headers = vec![
            ("Host".to_string(), host),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        RequestTemplate::new(
            "POST",
            path.to_string(),
            headers,
            Bytes::from_static(INTROSPECTION_BODY.as_bytes()),
        )
        .render()
    }
}
