//! A mutable request template: the engine's model of a seed request that active
//! checks mutate at an [`InsertionPoint`] and render back to raw HTTP/1.1 bytes.
//! Centralising mutation here keeps encoding and `Content-Length` recomputation
//! consistent so a check never hand-rolls HTTP.

use bytes::Bytes;

use crate::exchange::parse_query;
use crate::insertion::{InsertionPoint, PointKind};

/// An editable request. Cheap to clone + mutate per payload.
#[derive(Debug, Clone)]
pub struct RequestTemplate {
    pub method: String,
    /// Request-target: path plus optional `?query`.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl RequestTemplate {
    pub fn new(
        method: impl Into<String>,
        target: impl Into<String>,
        headers: Vec<(String, String)>,
        body: Bytes,
    ) -> Self {
        Self {
            method: method.into(),
            target: target.into(),
            headers,
            body,
        }
    }

    /// Serialise to byte-exact HTTP/1.1 (start line, CRLF headers, blank line,
    /// body). `Content-Length` is recomputed from the body; a stale
    /// `Transfer-Encoding` is dropped so the two can't disagree.
    pub fn render(&self) -> Bytes {
        let mut out = String::new();
        out.push_str(&format!("{} {} HTTP/1.1\r\n", self.method, self.target));
        for (k, v) in &self.headers {
            // Content-Length is recomputed below; a stale Transfer-Encoding
            // would conflict with it, so drop both stored forms.
            if k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        if !self.body.is_empty() {
            out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        out.push_str("\r\n");

        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        Bytes::from(bytes)
    }

    /// Return a clone with `point` set to `payload`.
    pub fn with_mutation(&self, point: &InsertionPoint, payload: &str) -> RequestTemplate {
        let mut next = self.clone();
        match point.kind {
            PointKind::Query => next.set_query_param(&point.name, payload),
            PointKind::Form => next.set_form_field(&point.name, payload),
            PointKind::Header => next.set_header(&point.name, payload),
            PointKind::Cookie => next.set_cookie(&point.name, payload),
            PointKind::PathSegment => next.set_path_segment(&point.name, payload),
            PointKind::JsonField => next.set_json_field(&point.name, payload),
            // The whole-request point is not a named value: mutation is the
            // identity. A check that `wants` it re-serialises the template or
            // sends byte-exact bytes via `ctx.send(raw)` itself.
            PointKind::Request => {}
        }
        next
    }

    /// Set the scalar at JSON `path` in the (JSON) body to `payload`, then
    /// re-serialise the body. `path` is the same round-trippable spelling the
    /// enumerator produced (`user.roles[0]`, `a.b.c`); an empty path replaces
    /// the whole root value. The payload is stored as a JSON **string** — serde
    /// does all the escaping, so a check must NOT percent-encode it. A body that
    /// isn't valid JSON, or a path that doesn't resolve, leaves the body
    /// unchanged. [`render`](Self::render) recomputes `Content-Length` from the
    /// new body, so the mutation is always consistent on the wire.
    fn set_json_field(&mut self, path: &str, payload: &str) {
        let mut root: serde_json::Value = match serde_json::from_slice(&self.body) {
            Ok(v) => v,
            Err(_) => return,
        };
        let Some(segs) = parse_json_path(path) else {
            return;
        };
        let new_value = serde_json::Value::String(payload.to_string());

        if segs.is_empty() {
            root = new_value;
        } else {
            let mut cur = &mut root;
            for seg in &segs[..segs.len() - 1] {
                cur = match seg {
                    PathSeg::Key(k) => match cur.as_object_mut().and_then(|o| o.get_mut(k)) {
                        Some(c) => c,
                        None => return,
                    },
                    PathSeg::Index(i) => match cur.as_array_mut().and_then(|a| a.get_mut(*i)) {
                        Some(c) => c,
                        None => return,
                    },
                };
            }
            match segs.last().expect("non-empty") {
                PathSeg::Key(k) => match cur.as_object_mut() {
                    Some(o) => {
                        o.insert(k.clone(), new_value);
                    }
                    None => return,
                },
                PathSeg::Index(i) => match cur.as_array_mut() {
                    Some(a) if *i < a.len() => a[*i] = new_value,
                    _ => return,
                },
            }
        }

        if let Ok(bytes) = serde_json::to_vec(&root) {
            self.body = Bytes::from(bytes);
        }
    }

    fn set_query_param(&mut self, name: &str, payload: &str) {
        let (path, query) = match self.target.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (self.target.clone(), String::new()),
        };
        let mut params = parse_query(&query);
        let mut found = false;
        for (k, v) in params.iter_mut() {
            if k == name {
                *v = payload.to_string();
                found = true;
            }
        }
        if !found {
            params.push((name.to_string(), payload.to_string()));
        }
        self.target = format!("{path}?{}", encode_pairs(&params));
    }

    fn set_form_field(&mut self, name: &str, payload: &str) {
        let body = String::from_utf8_lossy(&self.body);
        let mut params = parse_query(&body);
        let mut found = false;
        for (k, v) in params.iter_mut() {
            if k == name {
                *v = payload.to_string();
                found = true;
            }
        }
        if !found {
            params.push((name.to_string(), payload.to_string()));
        }
        self.body = Bytes::from(encode_pairs(&params));
    }

    fn set_header(&mut self, name: &str, payload: &str) {
        for (k, v) in self.headers.iter_mut() {
            if k.eq_ignore_ascii_case(name) {
                *v = payload.to_string();
                return;
            }
        }
        self.headers.push((name.to_string(), payload.to_string()));
    }

    fn set_cookie(&mut self, name: &str, payload: &str) {
        for (k, v) in self.headers.iter_mut() {
            if k.eq_ignore_ascii_case("cookie") {
                let mut pairs: Vec<(String, String)> = v
                    .split(';')
                    .map(|p| p.trim())
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        let (n, val) = p.split_once('=').unwrap_or((p, ""));
                        (n.to_string(), val.to_string())
                    })
                    .collect();
                let mut found = false;
                for (n, val) in pairs.iter_mut() {
                    if n == name {
                        *val = payload.to_string();
                        found = true;
                    }
                }
                if !found {
                    pairs.push((name.to_string(), payload.to_string()));
                }
                *v = pairs
                    .iter()
                    .map(|(n, val)| format!("{n}={val}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                return;
            }
        }
        self.headers
            .push(("Cookie".to_string(), format!("{name}={payload}")));
    }

    fn set_path_segment(&mut self, idx_name: &str, payload: &str) {
        let idx: usize = match idx_name.parse() {
            Ok(i) => i,
            Err(_) => return,
        };
        let (path, query) = match self.target.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (self.target.clone(), None),
        };
        let lead = path.starts_with('/');
        let mut segs: Vec<String> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if idx < segs.len() {
            segs[idx] = payload.to_string();
        }
        let mut rebuilt = String::new();
        if lead {
            rebuilt.push('/');
        }
        rebuilt.push_str(&segs.join("/"));
        if let Some(q) = query {
            rebuilt.push('?');
            rebuilt.push_str(&q);
        }
        self.target = rebuilt;
    }
}

/// One component of a parsed JSON path.
enum PathSeg {
    /// An object key (`.name`).
    Key(String),
    /// An array index (`[0]`).
    Index(usize),
}

/// Parse a JSON path such as `user.roles[0]` or `a.b.c` into components.
/// Object keys are the `.`-separated identifiers; `[n]` is an array index.
/// Returns `None` on a malformed path (unterminated `[` or a non-numeric
/// index). An empty string parses to an empty path (the root value).
fn parse_json_path(path: &str) -> Option<Vec<PathSeg>> {
    let mut segs = Vec::new();
    let mut buf = String::new();
    let chars: Vec<char> = path.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '.' => {
                if !buf.is_empty() {
                    segs.push(PathSeg::Key(std::mem::take(&mut buf)));
                }
                i += 1;
            }
            '[' => {
                if !buf.is_empty() {
                    segs.push(PathSeg::Key(std::mem::take(&mut buf)));
                }
                i += 1;
                let mut num = String::new();
                while i < chars.len() && chars[i] != ']' {
                    num.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return None; // unterminated `[`
                }
                i += 1; // consume ']'
                segs.push(PathSeg::Index(num.parse().ok()?));
            }
            c => {
                buf.push(c);
                i += 1;
            }
        }
    }
    if !buf.is_empty() {
        segs.push(PathSeg::Key(buf));
    }
    Some(segs)
}

/// `name=value&...` with values percent-encoded.
fn encode_pairs(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encode everything outside the unreserved set (RFC 3986) plus we
/// keep it conservative so payloads survive round-trips.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpl() -> RequestTemplate {
        RequestTemplate::new(
            "GET",
            "/search?q=hi&lang=en",
            vec![
                ("Host".into(), "example.com".into()),
                ("User-Agent".into(), "t".into()),
                ("Cookie".into(), "sid=abc; theme=dark".into()),
            ],
            Bytes::new(),
        )
    }

    fn point(kind: PointKind, name: &str) -> InsertionPoint {
        InsertionPoint {
            kind,
            name: name.into(),
            value: String::new(),
        }
    }

    #[test]
    fn renders_get_request() {
        let raw = tmpl().render();
        let s = String::from_utf8(raw.to_vec()).unwrap();
        assert!(s.starts_with("GET /search?q=hi&lang=en HTTP/1.1\r\n"));
        assert!(s.contains("Host: example.com\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn mutates_query_param() {
        let m = tmpl().with_mutation(&point(PointKind::Query, "q"), "<script>");
        assert!(m.target.starts_with("/search?"));
        assert!(m.target.contains("q=%3Cscript%3E"));
        assert!(m.target.contains("lang=en"));
    }

    #[test]
    fn mutates_header_and_cookie() {
        let m = tmpl().with_mutation(&point(PointKind::Header, "User-Agent"), "sqlmap");
        assert!(m
            .headers
            .iter()
            .any(|(k, v)| k == "User-Agent" && v == "sqlmap"));

        let c = tmpl().with_mutation(&point(PointKind::Cookie, "sid"), "INJ");
        let cookie = c.headers.iter().find(|(k, _)| k == "Cookie").unwrap();
        assert!(cookie.1.contains("sid=INJ"));
        assert!(cookie.1.contains("theme=dark"));
    }

    #[test]
    fn mutates_form_body_and_sets_content_length() {
        let t = RequestTemplate::new(
            "POST",
            "/login",
            vec![
                ("Host".into(), "x".into()),
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
                ("Content-Length".into(), "0".into()),
            ],
            Bytes::from_static(b"user=root&pass=x"),
        );
        let m = t.with_mutation(&point(PointKind::Form, "pass"), "secret");
        assert_eq!(&m.body[..], b"user=root&pass=secret");
        let s = String::from_utf8(m.render().to_vec()).unwrap();
        // Content-Length recomputed from the mutated body, only once.
        assert_eq!(s.matches("Content-Length:").count(), 1);
        assert!(s.contains(&format!("Content-Length: {}", m.body.len())));
        assert!(s.ends_with("user=root&pass=secret"));
    }

    #[test]
    fn mutates_path_segment() {
        let t = RequestTemplate::new("GET", "/api/users/42", vec![], Bytes::new());
        let m = t.with_mutation(&point(PointKind::PathSegment, "2"), "../../etc/passwd");
        assert_eq!(m.target, "/api/users/../../etc/passwd");
    }

    fn json_tmpl(body: &'static [u8]) -> RequestTemplate {
        RequestTemplate::new(
            "POST",
            "/api",
            vec![
                ("Host".into(), "x".into()),
                ("Content-Type".into(), "application/json".into()),
            ],
            Bytes::from_static(body),
        )
    }

    #[test]
    fn mutates_nested_json_object_field() {
        let t = json_tmpl(br#"{"user":{"name":"root","age":30}}"#);
        let m = t.with_mutation(&point(PointKind::JsonField, "user.name"), "' OR 1=1--");
        let v: serde_json::Value = serde_json::from_slice(&m.body).expect("valid JSON out");
        assert_eq!(v["user"]["name"], serde_json::json!("' OR 1=1--"));
        // Untouched fields survive and types are preserved.
        assert_eq!(v["user"]["age"], serde_json::json!(30));
    }

    #[test]
    fn mutates_json_array_element_and_roundtrips() {
        let t = json_tmpl(br#"{"roles":["admin","dev"]}"#);
        let m = t.with_mutation(&point(PointKind::JsonField, "roles[1]"), "pwned");
        let v: serde_json::Value = serde_json::from_slice(&m.body).expect("valid JSON out");
        assert_eq!(v["roles"][0], serde_json::json!("admin"));
        assert_eq!(v["roles"][1], serde_json::json!("pwned"));
    }

    #[test]
    fn json_payload_is_escaped_not_percent_encoded() {
        // A payload with JSON-significant chars must be serde-escaped so the
        // body stays valid JSON — never percent-encoded.
        let t = json_tmpl(br#"{"q":"hi"}"#);
        let m = t.with_mutation(&point(PointKind::JsonField, "q"), "a\"b\\c");
        let s = String::from_utf8(m.body.to_vec()).unwrap();
        assert!(s.contains(r#""q":"a\"b\\c""#), "serde-escaped, got {s}");
        // Still parses, and decodes back to the exact payload.
        let v: serde_json::Value = serde_json::from_slice(&m.body).unwrap();
        assert_eq!(v["q"], serde_json::json!("a\"b\\c"));
    }

    #[test]
    fn json_mutation_recomputes_content_length() {
        let t = RequestTemplate::new(
            "POST",
            "/api",
            vec![
                ("Host".into(), "x".into()),
                ("Content-Type".into(), "application/json".into()),
                ("Content-Length".into(), "0".into()),
            ],
            Bytes::from_static(br#"{"q":"hi"}"#),
        );
        let m = t.with_mutation(&point(PointKind::JsonField, "q"), "longer-value");
        let s = String::from_utf8(m.render().to_vec()).unwrap();
        assert_eq!(s.matches("Content-Length:").count(), 1);
        assert!(s.contains(&format!("Content-Length: {}", m.body.len())));
        // The rendered body is exactly the mutated JSON.
        assert!(s.ends_with(&String::from_utf8(m.body.to_vec()).unwrap()));
    }

    #[test]
    fn json_mutation_leaves_non_json_body_untouched() {
        let t = json_tmpl(b"not json at all");
        let m = t.with_mutation(&point(PointKind::JsonField, "q"), "x");
        assert_eq!(&m.body[..], b"not json at all");
    }

    #[test]
    fn json_mutation_ignores_unresolvable_path() {
        let t = json_tmpl(br#"{"a":"b"}"#);
        let m = t.with_mutation(&point(PointKind::JsonField, "nope.deep"), "x");
        assert_eq!(&m.body[..], br#"{"a":"b"}"#);
    }
}
