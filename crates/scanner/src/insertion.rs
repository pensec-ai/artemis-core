//! Insertion points: the locations in a request an active check mutates. The
//! enumerator parses a seed request into a flat list of points, each able to
//! describe itself as a finding `insertion_point` string and to rebuild the
//! request with a mutated value.

use crate::exchange::parse_query;

/// Where in the request a value lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointKind {
    /// URL query parameter.
    Query,
    /// `application/x-www-form-urlencoded` body field.
    Form,
    /// Request header.
    Header,
    /// Cookie name/value pair (from the `Cookie` header).
    Cookie,
    /// A path segment (indexed from 0 at the first segment).
    PathSegment,
    /// A scalar leaf of an `application/json` request body, named by a
    /// round-trippable JSON path (e.g. `user.roles[0]`, `a.b.c`).
    JsonField,
    /// A single synthetic whole-request insertion point, always enumerated
    /// exactly once per target regardless of parameters. Its
    /// [`with_mutation`](crate::request::RequestTemplate::with_mutation) is the
    /// identity: a check that `wants` this point acts once per target and builds
    /// its own request (via `ctx.send(raw)` or by re-serialising the template),
    /// rather than mutating a named value. Used by checks that probe the target
    /// as a whole — GraphQL introspection, the XXE body probe — instead of
    /// fuzzing one value at a time.
    Request,
}

impl PointKind {
    fn prefix(&self) -> &'static str {
        match self {
            PointKind::Query => "param",
            PointKind::Form => "form",
            PointKind::Header => "header",
            PointKind::Cookie => "cookie",
            PointKind::PathSegment => "path",
            PointKind::JsonField => "json",
            PointKind::Request => "request",
        }
    }
}

/// One mutable location, with its current value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertionPoint {
    pub kind: PointKind,
    /// Parameter / header / cookie name, or the path-segment index as text.
    pub name: String,
    /// Current value at this point.
    pub value: String,
}

impl InsertionPoint {
    /// The canonical `insertion_point` string stored on findings,
    /// e.g. `"param:q"`, `"header:User-Agent"`, `"path:2"`.
    pub fn label(&self) -> String {
        format!("{}:{}", self.kind.prefix(), self.name)
    }
}

/// Request facts the enumerator needs. Deliberately decoupled from
/// `ExchangeView` so a check can also enumerate a freshly-built request.
pub struct SeedRequest<'a> {
    pub method: &'a str,
    /// Request-target (path + optional `?query`).
    pub target: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

/// Headers a scanner should never treat as insertion points (mutating them
/// breaks the request or just wastes payloads).
///
/// `host` is deliberately NOT skipped: the `Host` (and `X-Forwarded-*`) headers
/// are legitimate insertion points for host-header injection / routing-based
/// SSRF / cache-poisoning checks. The connection still goes to the resolved
/// `host:port`; only the `Host` header *bytes* change, which is exactly what
/// those checks need.
const SKIP_HEADERS: &[&str] = &["content-length", "connection", "cookie"];

/// Enumerate every insertion point in a seed request.
pub fn enumerate(seed: &SeedRequest<'_>) -> Vec<InsertionPoint> {
    let mut points = Vec::new();

    // Query params.
    if let Some((_, q)) = seed.target.split_once('?') {
        for (name, value) in parse_query(q) {
            points.push(InsertionPoint {
                kind: PointKind::Query,
                name,
                value,
            });
        }
    }

    // Path segments (non-empty).
    let path = seed
        .target
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(seed.target);
    for (idx, seg) in path.split('/').filter(|s| !s.is_empty()).enumerate() {
        points.push(InsertionPoint {
            kind: PointKind::PathSegment,
            name: idx.to_string(),
            value: seg.to_string(),
        });
    }

    // Request body, dispatched on the content type.
    let ct = content_type(seed.headers);
    if ct.is_some_and(|ct| ct.starts_with("application/x-www-form-urlencoded")) {
        let body = String::from_utf8_lossy(seed.body);
        for (name, value) in parse_query(&body) {
            points.push(InsertionPoint {
                kind: PointKind::Form,
                name,
                value,
            });
        }
    } else if ct.is_some_and(|ct| ct.starts_with("application/json")) {
        // One insertion point per scalar leaf (string/number/bool), named by a
        // JSON path that round-trips through `RequestTemplate::set_json_field`.
        // A body that isn't valid JSON yields no points (rather than erroring).
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(seed.body) {
            enumerate_json(String::new(), &v, &mut points);
        }
    }

    // Cookies.
    if let Some(cookie) = header_get(seed.headers, "cookie") {
        for pair in cookie.split(';') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            points.push(InsertionPoint {
                kind: PointKind::Cookie,
                name: name.to_string(),
                value: value.to_string(),
            });
        }
    }

    // Headers (minus the structural ones).
    for (name, value) in seed.headers {
        if SKIP_HEADERS.iter().any(|s| name.eq_ignore_ascii_case(s)) {
            continue;
        }
        points.push(InsertionPoint {
            kind: PointKind::Header,
            name: name.clone(),
            value: value.clone(),
        });
    }

    // One synthetic whole-request point, always present, for checks that probe
    // the target once rather than per-parameter (GraphQL introspection, XXE).
    points.push(InsertionPoint {
        kind: PointKind::Request,
        name: "whole".to_string(),
        value: String::new(),
    });

    points
}

fn content_type(headers: &[(String, String)]) -> Option<&str> {
    header_get(headers, "content-type")
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Walk a JSON value, pushing one [`InsertionPoint`] per scalar leaf. `prefix`
/// is the JSON path accumulated so far: object keys are joined with `.` and
/// array elements with `[index]`, e.g. `user.roles[0]` or `a.b.c`. The path is
/// the exact spelling [`RequestTemplate::set_json_field`] parses back, so a
/// point round-trips. Objects and arrays recurse; `null` is not a mutable leaf.
fn enumerate_json(prefix: String, value: &serde_json::Value, out: &mut Vec<InsertionPoint>) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let child = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                enumerate_json(child, v, out);
            }
        }
        Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                enumerate_json(format!("{prefix}[{i}]"), v, out);
            }
        }
        Value::String(s) => out.push(InsertionPoint {
            kind: PointKind::JsonField,
            name: prefix,
            value: s.clone(),
        }),
        Value::Number(n) => out.push(InsertionPoint {
            kind: PointKind::JsonField,
            name: prefix,
            value: n.to_string(),
        }),
        Value::Bool(b) => out.push(InsertionPoint {
            kind: PointKind::JsonField,
            name: prefix,
            value: b.to_string(),
        }),
        Value::Null => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_query_path_and_headers() {
        let headers = vec![
            ("Host".to_string(), "example.com".to_string()),
            ("User-Agent".to_string(), "t".to_string()),
            ("Cookie".to_string(), "sid=abc; theme=dark".to_string()),
        ];
        let seed = SeedRequest {
            method: "GET",
            target: "/api/users/42?q=hi",
            headers: &headers,
            body: b"",
        };
        let pts = enumerate(&seed);

        // query
        assert!(pts.contains(&InsertionPoint {
            kind: PointKind::Query,
            name: "q".into(),
            value: "hi".into()
        }));
        // path segments api / users / 42
        assert_eq!(
            pts.iter()
                .filter(|p| p.kind == PointKind::PathSegment)
                .count(),
            3
        );
        // cookies
        assert!(pts
            .iter()
            .any(|p| p.kind == PointKind::Cookie && p.name == "sid"));
        assert!(pts
            .iter()
            .any(|p| p.kind == PointKind::Cookie && p.name == "theme"));
        // header (User-Agent); Host is now an insertion point (carve-out), but
        // Cookie stays skipped (it is enumerated as individual Cookie points).
        assert!(pts
            .iter()
            .any(|p| p.kind == PointKind::Header && p.name == "User-Agent"));
        assert!(
            pts.iter()
                .any(|p| p.kind == PointKind::Header && p.name.eq_ignore_ascii_case("host")),
            "Host is now an insertion point after the carve-out"
        );
        assert!(!pts
            .iter()
            .any(|p| p.kind == PointKind::Header && p.name.eq_ignore_ascii_case("cookie")));
    }

    #[test]
    fn host_header_is_enumerated() {
        let headers = vec![
            ("Host".to_string(), "example.com".to_string()),
            ("X-Forwarded-Host".to_string(), "example.com".to_string()),
        ];
        let seed = SeedRequest {
            method: "GET",
            target: "/",
            headers: &headers,
            body: b"",
        };
        let pts = enumerate(&seed);
        let host = pts
            .iter()
            .find(|p| p.kind == PointKind::Header && p.name.eq_ignore_ascii_case("host"))
            .expect("Host enumerated");
        assert_eq!(host.value, "example.com");
        assert_eq!(host.label(), "header:Host");
        // X-Forwarded-* comes along for free as an ordinary header point.
        assert!(pts
            .iter()
            .any(|p| p.kind == PointKind::Header && p.name == "X-Forwarded-Host"));
    }

    #[test]
    fn enumerates_json_body_nested_object_and_array() {
        let headers = vec![
            ("Host".to_string(), "x".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let body = br#"{"user":{"name":"root","roles":["admin","dev"],"age":30,"active":true},"tag":null}"#;
        let seed = SeedRequest {
            method: "POST",
            target: "/api",
            headers: &headers,
            body,
        };
        let pts = enumerate(&seed);
        let json: Vec<&InsertionPoint> = pts
            .iter()
            .filter(|p| p.kind == PointKind::JsonField)
            .collect();

        // Scalars only: name, roles[0], roles[1], age, active — not the null tag.
        assert_eq!(json.len(), 5, "five scalar leaves, got {json:?}");
        let by_name = |n: &str| json.iter().find(|p| p.name == n);

        assert_eq!(by_name("user.name").map(|p| p.value.as_str()), Some("root"));
        assert_eq!(
            by_name("user.roles[0]").map(|p| p.value.as_str()),
            Some("admin")
        );
        assert_eq!(
            by_name("user.roles[1]").map(|p| p.value.as_str()),
            Some("dev")
        );
        assert_eq!(by_name("user.age").map(|p| p.value.as_str()), Some("30"));
        assert_eq!(
            by_name("user.active").map(|p| p.value.as_str()),
            Some("true")
        );
        assert!(by_name("tag").is_none(), "null is not a mutable leaf");

        // Labels carry the `json:` prefix.
        assert_eq!(
            by_name("user.roles[0]").unwrap().label(),
            "json:user.roles[0]"
        );
    }

    #[test]
    fn json_body_only_enumerated_for_json_content_type() {
        // The same bytes under a form content type are not parsed as JSON.
        let headers = vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let seed = SeedRequest {
            method: "POST",
            target: "/api",
            headers: &headers,
            body: br#"{"a":"b"}"#,
        };
        assert!(enumerate(&seed)
            .iter()
            .all(|p| p.kind != PointKind::JsonField));
    }

    #[test]
    fn malformed_json_body_yields_no_json_points() {
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let seed = SeedRequest {
            method: "POST",
            target: "/api",
            headers: &headers,
            body: b"{not valid json",
        };
        assert!(enumerate(&seed)
            .iter()
            .all(|p| p.kind != PointKind::JsonField));
    }

    #[test]
    fn whole_request_point_always_enumerated_once() {
        // No params, no body: the synthetic Request point is still present, once.
        let bare = SeedRequest {
            method: "GET",
            target: "/",
            headers: &[],
            body: b"",
        };
        let pts = enumerate(&bare);
        assert_eq!(
            pts.iter().filter(|p| p.kind == PointKind::Request).count(),
            1,
            "exactly one Request point even on a bare request"
        );
        let r = pts.iter().find(|p| p.kind == PointKind::Request).unwrap();
        assert_eq!(r.label(), "request:whole");

        // A rich request with many params still yields exactly one.
        let headers = vec![("Host".to_string(), "x".to_string())];
        let rich = SeedRequest {
            method: "POST",
            target: "/a/b?x=1&y=2",
            headers: &headers,
            body: b"",
        };
        assert_eq!(
            enumerate(&rich)
                .iter()
                .filter(|p| p.kind == PointKind::Request)
                .count(),
            1
        );
    }

    #[test]
    fn enumerates_form_body() {
        let headers = vec![
            ("Host".to_string(), "x".to_string()),
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
        ];
        let seed = SeedRequest {
            method: "POST",
            target: "/login",
            headers: &headers,
            body: b"user=root&pass=secret",
        };
        let pts = enumerate(&seed);
        assert!(pts
            .iter()
            .any(|p| p.kind == PointKind::Form && p.name == "user"));
        assert!(pts
            .iter()
            .any(|p| p.kind == PointKind::Form && p.name == "pass"));
    }

    #[test]
    fn label_format() {
        let p = InsertionPoint {
            kind: PointKind::Query,
            name: "q".into(),
            value: "v".into(),
        };
        assert_eq!(p.label(), "param:q");
        let h = InsertionPoint {
            kind: PointKind::Header,
            name: "X-Foo".into(),
            value: "v".into(),
        };
        assert_eq!(h.label(), "header:X-Foo");
    }
}
