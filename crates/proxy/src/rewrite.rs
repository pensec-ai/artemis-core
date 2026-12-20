//! Rule-driven byte-level match-and-replace on in-flight requests and
//! responses. Patches apply right-to-left so earlier indices stay valid.

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::ops::RangeInclusive;
use std::sync::Arc;

/// Direction filter on a rewrite rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum RewriteDirection {
    #[default]
    Request,
    Response,
    Both,
}

/// What part of the message a rule scopes to.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RewriteTarget {
    /// Rewrite an HTTP header name across all headers (rare).
    HeaderName,
    /// Rewrite values of a named header (case-insensitive name match).
    HeaderValue { name: String },
    /// Rewrite the request line / status line.
    FirstLine,
    /// Rewrite raw body bytes.
    Body,
    /// Rewrite a query parameter value.
    QueryParam { name: String },
    /// Rewrite an `application/x-www-form-urlencoded` form param value.
    FormParam { name: String },
}

/// Match style: literal byte match or regex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchType {
    Literal,
    Regex,
}

/// Source-of-truth rule struct (persisted in SQLite).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteRule {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub position: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub direction: RewriteDirection,
    pub target: RewriteTarget,
    pub match_type: MatchType,
    pub match_text: String,
    pub replace_text: String,

    // Scope filters — None / empty means "any".
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub host_glob: Option<String>,
    #[serde(default)]
    pub path_glob: Option<String>,
    #[serde(default)]
    pub status_min: Option<u16>,
    #[serde(default)]
    pub status_max: Option<u16>,
}

fn default_true() -> bool {
    true
}

/// A `RewriteRule` compiled for the hot path. Uses the `bytes` regex variant
/// deliberately: the UTF-8 variant rejects invalid bytes in binary bodies.
#[derive(Debug)]
pub struct CompiledRule {
    pub direction: RewriteDirection,
    pub target: RewriteTarget,
    pub matcher: Matcher,
    pub replacement: Bytes,
    pub method: Option<String>,
    pub host_glob: Option<String>,
    pub path_glob: Option<String>,
    pub status: Option<RangeInclusive<u16>>,
}

#[derive(Debug)]
pub enum Matcher {
    Literal(Bytes),
    Regex(Regex),
}

#[derive(Debug, Clone, Default)]
pub struct CompiledRewriteSet {
    pub request_rules: Vec<Arc<CompiledRule>>,
    pub response_rules: Vec<Arc<CompiledRule>>,
}

/// Lock-free shared rule set: cheap clone of an `Arc`; atomic swap on edit.
pub type SharedRules = Arc<ArcSwap<CompiledRewriteSet>>;

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("invalid regex: {0}")]
    BadRegex(String),
}

const REGEX_SIZE_LIMIT: usize = 1 << 20;

pub fn compile(rules: &[RewriteRule]) -> Result<CompiledRewriteSet, CompileError> {
    let mut req = Vec::new();
    let mut res = Vec::new();
    for r in rules.iter().filter(|r| r.enabled) {
        let matcher = match r.match_type {
            MatchType::Literal => Matcher::Literal(Bytes::copy_from_slice(r.match_text.as_bytes())),
            MatchType::Regex => Matcher::Regex(
                regex::bytes::RegexBuilder::new(&r.match_text)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|e| CompileError::BadRegex(e.to_string()))?,
            ),
        };
        let compiled = Arc::new(CompiledRule {
            direction: r.direction,
            target: r.target.clone(),
            matcher,
            replacement: Bytes::copy_from_slice(r.replace_text.as_bytes()),
            method: r.method.clone(),
            host_glob: r.host_glob.clone(),
            path_glob: r.path_glob.clone(),
            status: match (r.status_min, r.status_max) {
                (Some(lo), Some(hi)) => Some(lo..=hi),
                (Some(lo), None) => Some(lo..=999),
                (None, Some(hi)) => Some(0..=hi),
                _ => None,
            },
        });
        if matches!(
            r.direction,
            RewriteDirection::Request | RewriteDirection::Both
        ) {
            req.push(compiled.clone());
        }
        if matches!(
            r.direction,
            RewriteDirection::Response | RewriteDirection::Both
        ) {
            res.push(compiled);
        }
    }
    Ok(CompiledRewriteSet {
        request_rules: req,
        response_rules: res,
    })
}

/// Context for a rule evaluation: filters on host / method / path / status.
#[derive(Debug, Clone)]
pub struct RewriteCtx<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub status: Option<u16>,
}

/// Telemetry record produced for each rule whose match list was non-empty.
#[derive(Debug, Clone, Serialize)]
pub struct RewriteApplication {
    pub target: String,
    pub count: usize,
}

fn glob_matches(glob: &str, value: &str) -> bool {
    // Tiny wildcard glob: `*` matches anything. We support a single wildcard
    // anywhere; complex patterns are handled by the user supplying a regex
    // in `match_text` instead.
    if glob.is_empty() || glob == "*" {
        return true;
    }
    let v = value.to_ascii_lowercase();
    let g = glob.to_ascii_lowercase();
    if let Some((pre, post)) = g.split_once('*') {
        v.starts_with(pre) && v.ends_with(post)
    } else {
        v == g
    }
}

fn rule_in_scope(rule: &CompiledRule, ctx: &RewriteCtx) -> bool {
    if let Some(m) = rule.method.as_deref() {
        let m = m.trim();
        if !m.is_empty() && !m.eq_ignore_ascii_case(ctx.method) {
            return false;
        }
    }
    if let Some(h) = rule.host_glob.as_deref() {
        if !glob_matches(h, ctx.host) {
            return false;
        }
    }
    if let Some(p) = rule.path_glob.as_deref() {
        if !glob_matches(p, ctx.path) {
            return false;
        }
    }
    if let Some(range) = &rule.status {
        match ctx.status {
            Some(s) if range.contains(&s) => {}
            _ => return false,
        }
    }
    true
}

/// Apply request-direction rules to `bytes`. Returns the list of applications
/// (one record per rule that matched at least once).
pub fn apply_request(
    bytes: &mut BytesMut,
    set: &CompiledRewriteSet,
    ctx: &RewriteCtx<'_>,
) -> Vec<RewriteApplication> {
    apply_rules(bytes, &set.request_rules, ctx, false)
}

/// Apply response-direction rules.
pub fn apply_response(
    bytes: &mut BytesMut,
    set: &CompiledRewriteSet,
    ctx: &RewriteCtx<'_>,
) -> Vec<RewriteApplication> {
    apply_rules(bytes, &set.response_rules, ctx, true)
}

fn apply_rules(
    bytes: &mut BytesMut,
    rules: &[Arc<CompiledRule>],
    ctx: &RewriteCtx<'_>,
    is_response: bool,
) -> Vec<RewriteApplication> {
    let mut applications = Vec::new();
    for rule in rules {
        if !rule_in_scope(rule, ctx) {
            continue;
        }
        let matches = find_matches(bytes, rule, is_response);
        if matches.is_empty() {
            continue;
        }
        let count = matches.len();
        // Apply patches right-to-left so earlier indices remain valid.
        let mut sorted = matches;
        sorted.sort_by_key(|m| std::cmp::Reverse(m.start));
        for m in sorted {
            let replacement = expand_replacement(&rule.replacement, &m, &rule.matcher, bytes);
            splice(bytes, m.start, m.end, &replacement);
        }
        applications.push(RewriteApplication {
            target: target_label(&rule.target),
            count,
        });
    }
    // After body rewrites, recompute Content-Length when needed.
    if changed_body(&applications) {
        recompute_content_length(bytes);
    }
    applications
}

fn changed_body(applications: &[RewriteApplication]) -> bool {
    applications
        .iter()
        .any(|a| a.target == "body" || a.target.starts_with("form_param:"))
}

impl CompiledRule {
    fn targets_body(&self) -> bool {
        matches!(
            self.target,
            RewriteTarget::Body | RewriteTarget::FormParam { .. }
        )
    }
}

/// Whether any rule that applies here needs the message body.
pub(crate) fn needs_body(rules: &[Arc<CompiledRule>], ctx: &RewriteCtx<'_>) -> bool {
    rules
        .iter()
        .any(|r| r.targets_body() && rule_in_scope(r, ctx))
}

/// Apply only the rules for the first line and headers. The rest of `message`
/// is not looked at, so it may hold all, part or none of the body.
pub(crate) fn rewrite_head(
    message: &Bytes,
    rules: &[Arc<CompiledRule>],
    ctx: &RewriteCtx<'_>,
) -> Bytes {
    let rules: Vec<_> = rules
        .iter()
        .filter(|r| !r.targets_body())
        .cloned()
        .collect();
    if rules.is_empty() {
        return message.clone();
    }
    let mut buf = BytesMut::from(&message[..]);
    apply_rules(&mut buf, &rules, ctx, ctx.status.is_some());
    buf.freeze()
}

/// Apply rules to a complete message. Body rules match `plain`, the message
/// without chunked framing or compression; if none of them matches, the
/// original framing and encoding are kept.
pub(crate) fn rewrite_message(
    message: &Bytes,
    rules: &[Arc<CompiledRule>],
    ctx: &RewriteCtx<'_>,
    plain: impl FnOnce() -> Option<Bytes>,
) -> Bytes {
    if needs_body(rules, ctx) {
        if let Some(plain) = plain() {
            let mut buf = BytesMut::from(&plain[..]);
            let applied = apply_rules(&mut buf, rules, ctx, ctx.status.is_some());
            if changed_body(&applied) {
                return buf.freeze();
            }
        }
    }
    rewrite_head(message, rules, ctx)
}

#[derive(Debug, Clone, Copy)]
struct Match {
    start: usize,
    end: usize,
}

fn target_label(t: &RewriteTarget) -> String {
    match t {
        RewriteTarget::HeaderName => "header_name".into(),
        RewriteTarget::HeaderValue { name } => format!("header_value:{name}"),
        RewriteTarget::FirstLine => "first_line".into(),
        RewriteTarget::Body => "body".into(),
        RewriteTarget::QueryParam { name } => format!("query_param:{name}"),
        RewriteTarget::FormParam { name } => format!("form_param:{name}"),
    }
}

fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

fn find_first_line_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

fn find_matches(bytes: &BytesMut, rule: &CompiledRule, _is_response: bool) -> Vec<Match> {
    let buf = bytes.as_ref();
    let head_end = match find_head_end(buf) {
        Some(p) => p,
        None => return Vec::new(),
    };
    match &rule.target {
        RewriteTarget::FirstLine => {
            let line_end = find_first_line_end(buf).unwrap_or(head_end.saturating_sub(2));
            collect_matches_in_range(buf, 0, line_end, &rule.matcher)
        }
        RewriteTarget::HeaderName => {
            let mut out = Vec::new();
            for (name_range, _) in iter_headers(buf, head_end) {
                out.extend(collect_matches_in_range(
                    buf,
                    name_range.start,
                    name_range.end,
                    &rule.matcher,
                ));
            }
            out
        }
        RewriteTarget::HeaderValue { name } => {
            let mut out = Vec::new();
            for (name_range, value_range) in iter_headers(buf, head_end) {
                let n = &buf[name_range.start..name_range.end];
                if !n.eq_ignore_ascii_case(name.as_bytes()) {
                    continue;
                }
                out.extend(collect_matches_in_range(
                    buf,
                    value_range.start,
                    value_range.end,
                    &rule.matcher,
                ));
            }
            out
        }
        RewriteTarget::Body => collect_matches_in_range(buf, head_end, buf.len(), &rule.matcher),
        RewriteTarget::QueryParam { name } => {
            let line_end = find_first_line_end(buf).unwrap_or(head_end.saturating_sub(2));
            find_param_value_matches(buf, 0, line_end, b'?', b'&', name, &rule.matcher)
        }
        RewriteTarget::FormParam { name } => {
            // application/x-www-form-urlencoded body
            find_param_value_matches(buf, head_end, buf.len(), 0, b'&', name, &rule.matcher)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Range {
    start: usize,
    end: usize,
}

fn iter_headers(buf: &[u8], head_end: usize) -> Vec<(Range, Range)> {
    let mut out = Vec::new();
    // Skip the first line.
    let first_line_end = match find_first_line_end(buf) {
        Some(p) => p + 2,
        None => return out,
    };
    let mut pos = first_line_end;
    while pos < head_end.saturating_sub(2) {
        let line_end = match buf[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => pos + p,
            None => break,
        };
        if line_end == pos {
            break; // empty line marks end of headers
        }
        let line = &buf[pos..line_end];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name_start = pos;
            let name_end = pos + colon;
            // Skip leading whitespace on the value.
            let mut value_start = name_end + 1;
            while value_start < line_end && (buf[value_start] == b' ' || buf[value_start] == b'\t')
            {
                value_start += 1;
            }
            let value_end = line_end;
            out.push((
                Range {
                    start: name_start,
                    end: name_end,
                },
                Range {
                    start: value_start,
                    end: value_end,
                },
            ));
        }
        pos = line_end + 2;
    }
    out
}

fn collect_matches_in_range(buf: &[u8], start: usize, end: usize, matcher: &Matcher) -> Vec<Match> {
    let slice = &buf[start..end];
    match matcher {
        Matcher::Literal(needle) => {
            let mut out = Vec::new();
            if needle.is_empty() {
                return out;
            }
            let mut from = 0usize;
            while let Some(p) = slice[from..]
                .windows(needle.len())
                .position(|w| w == &needle[..])
            {
                let m_start = start + from + p;
                let m_end = m_start + needle.len();
                out.push(Match {
                    start: m_start,
                    end: m_end,
                });
                from += p + needle.len();
                if from >= slice.len() {
                    break;
                }
            }
            out
        }
        Matcher::Regex(re) => re
            .find_iter(slice)
            .map(|m| Match {
                start: start + m.start(),
                end: start + m.end(),
            })
            .collect(),
    }
}

fn find_param_value_matches(
    buf: &[u8],
    range_start: usize,
    range_end: usize,
    leading_sep: u8,
    pair_sep: u8,
    name: &str,
    matcher: &Matcher,
) -> Vec<Match> {
    if range_start >= range_end {
        return Vec::new();
    }
    let slice = &buf[range_start..range_end];
    // Find the start of the parameter region: for query strings, after the
    // first `?`; for forms, the entire body.
    let region_start = if leading_sep == 0 {
        0usize
    } else if let Some(p) = slice.iter().position(|&b| b == leading_sep) {
        p + 1
    } else {
        return Vec::new();
    };
    let region = &slice[region_start..];
    // Stop at first whitespace for query strings (which terminates the URL).
    let region_len = region
        .iter()
        .position(|&b| b == b' ')
        .unwrap_or(region.len());
    let region = &region[..region_len];

    let mut out = Vec::new();
    let mut pair_pos = 0usize;
    while pair_pos < region.len() {
        let next_sep = region[pair_pos..]
            .iter()
            .position(|&b| b == pair_sep)
            .map(|p| pair_pos + p)
            .unwrap_or(region.len());
        let pair = &region[pair_pos..next_sep];
        if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            let n = &pair[..eq];
            if n.eq_ignore_ascii_case(name.as_bytes()) {
                let v_start = range_start + region_start + pair_pos + eq + 1;
                let v_end = range_start + region_start + next_sep;
                out.extend(collect_matches_in_range(buf, v_start, v_end, matcher));
            }
        }
        pair_pos = next_sep + 1;
    }
    out
}

fn expand_replacement(template: &Bytes, m: &Match, matcher: &Matcher, bytes: &BytesMut) -> Bytes {
    if let Matcher::Regex(re) = matcher {
        let captured = re
            .captures(&bytes[m.start..m.end])
            .or_else(|| re.captures(bytes.as_ref()));
        if let Some(caps) = captured {
            // Use regex's `expand` to substitute `$1`, `$name` etc. into the
            // replacement template against this match's captures.
            let mut out = Vec::with_capacity(template.len());
            caps.expand(template.as_ref(), &mut out);
            return Bytes::from(out);
        }
    }
    template.clone()
}

fn splice(bytes: &mut BytesMut, start: usize, end: usize, replacement: &[u8]) {
    let tail: Vec<u8> = bytes[end..].to_vec();
    bytes.truncate(start);
    bytes.extend_from_slice(replacement);
    bytes.extend_from_slice(&tail);
}

/// Public version: callers (e.g. response interception after a manual edit)
/// can use this to resync `Content-Length` after they have changed the body.
pub fn recompute_content_length_if_needed(bytes: &mut BytesMut) {
    recompute_content_length(bytes)
}

/// If the message has a `Content-Length` header, recompute it to match the
/// actual body length. Untouched if `Transfer-Encoding: chunked` is in use.
fn recompute_content_length(bytes: &mut BytesMut) {
    let head_end = match find_head_end(bytes.as_ref()) {
        Some(p) => p,
        None => return,
    };
    let body_len = bytes.len() - head_end;
    let head = bytes[..head_end].to_vec();
    if head
        .windows(20)
        .any(|w| eq_ignore_ascii_case(w, b"transfer-encoding: c"))
        || head
            .windows(20)
            .any(|w| eq_ignore_ascii_case(w, b"transfer-encoding:c"))
    {
        return;
    }
    let new_head = rewrite_content_length_header(&head, body_len);
    if new_head.len() == head.len() && new_head == head {
        return;
    }
    let mut buf = BytesMut::with_capacity(new_head.len() + body_len);
    buf.extend_from_slice(&new_head);
    if body_len > 0 {
        buf.extend_from_slice(&bytes[head_end..]);
    }
    *bytes = buf;
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn rewrite_content_length_header(head: &[u8], body_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 8);
    let mut pos = 0usize;
    let mut wrote_cl = false;
    while pos < head.len() {
        let line_end = match head[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => pos + p,
            None => break,
        };
        let line = &head[pos..line_end];
        let is_cl = line.len() >= 14
            && line
                .iter()
                .take(14)
                .zip(b"content-length".iter())
                .all(|(x, y)| x.eq_ignore_ascii_case(y))
            && line.get(14).is_some_and(|&b| b == b':');
        if is_cl {
            out.extend_from_slice(format!("Content-Length: {body_len}").as_bytes());
            out.extend_from_slice(b"\r\n");
            wrote_cl = true;
        } else {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        pos = line_end + 2;
        if line.is_empty() {
            // The empty line we just wrote ended the head.
            // pos already advanced past CRLF.
            if !wrote_cl && body_len > 0 {
                // Insert Content-Length before the blank line we already
                // emitted. To do that cleanly: rewind and reconstruct.
                let mut rebuilt = Vec::with_capacity(out.len() + 24);
                if let Some(p) = out.windows(4).rposition(|w| w == b"\r\n\r\n") {
                    rebuilt.extend_from_slice(&out[..p + 2]);
                    rebuilt.extend_from_slice(format!("Content-Length: {body_len}\r\n").as_bytes());
                    rebuilt.extend_from_slice(b"\r\n");
                    out = rebuilt;
                }
            }
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(method: &str, host: &str, path: &str) -> RewriteCtx<'static> {
        // Use Box::leak to keep refs alive for the test scope.
        let m: &'static str = Box::leak(method.to_string().into_boxed_str());
        let h: &'static str = Box::leak(host.to_string().into_boxed_str());
        let p: &'static str = Box::leak(path.to_string().into_boxed_str());
        RewriteCtx {
            method: m,
            host: h,
            path: p,
            status: None,
        }
    }

    fn ctx_status(method: &str, host: &str, path: &str, status: u16) -> RewriteCtx<'static> {
        let mut c = ctx(method, host, path);
        c.status = Some(status);
        c
    }

    fn lit(direction: RewriteDirection, target: RewriteTarget, m: &str, r: &str) -> RewriteRule {
        RewriteRule {
            id: 0,
            position: 0,
            enabled: true,
            direction,
            target,
            match_type: MatchType::Literal,
            match_text: m.into(),
            replace_text: r.into(),
            method: None,
            host_glob: None,
            path_glob: None,
            status_min: None,
            status_max: None,
        }
    }

    #[test]
    fn header_value_swap() {
        let rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::HeaderValue {
                name: "Host".into(),
            },
            "old.example.com",
            "new.example.com",
        )];
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(
            &b"GET / HTTP/1.1\r\nHost: old.example.com\r\nContent-Length: 0\r\n\r\n"[..],
        );
        let apps = apply_request(&mut buf, &set, &ctx("GET", "old.example.com", "/"));
        assert_eq!(apps.len(), 1);
        assert!(buf.starts_with(b"GET / HTTP/1.1\r\nHost: new.example.com\r\n"));
    }

    #[test]
    fn regex_with_backref() {
        let mut rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::HeaderValue {
                name: "User-Agent".into(),
            },
            "(.+)",
            "Mocked $1",
        )];
        rules[0].match_type = MatchType::Regex;
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\nUser-Agent: curl/8.0\r\n\r\n"[..]);
        apply_request(&mut buf, &set, &ctx("GET", "x", "/"));
        let out = String::from_utf8_lossy(&buf);
        assert!(out.contains("User-Agent: Mocked curl/8.0"), "got: {out}");
    }

    #[test]
    fn body_redact_recomputes_content_length() {
        let mut rules = vec![lit(
            RewriteDirection::Response,
            RewriteTarget::Body,
            r#""token":"[a-zA-Z0-9]+""#,
            r#""token":"REDACTED""#,
        )];
        rules[0].match_type = MatchType::Regex;
        let set = compile(&rules).unwrap();
        let body = r#"{"token":"abcdef123","ok":true}"#;
        let mut buf = BytesMut::from(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        let apps = apply_response(&mut buf, &set, &ctx_status("GET", "x", "/", 200));
        assert_eq!(apps.len(), 1);
        let s = String::from_utf8_lossy(&buf);
        assert!(s.contains("REDACTED"));
        let body_pos = s.find("\r\n\r\n").unwrap() + 4;
        let body_len = buf.len() - body_pos;
        assert!(s.contains(&format!("Content-Length: {body_len}")));
    }

    #[test]
    fn first_line_rewrite() {
        let rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::FirstLine,
            "/api/v1/",
            "/api/v2/",
        )];
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(&b"POST /api/v1/login HTTP/1.1\r\nHost: x\r\n\r\n"[..]);
        apply_request(&mut buf, &set, &ctx("POST", "x", "/api/v1/login"));
        assert!(buf.starts_with(b"POST /api/v2/login HTTP/1.1\r\n"));
    }

    #[test]
    fn host_glob_filters_other_hosts() {
        let mut rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::HeaderValue {
                name: "X-Test".into(),
            },
            "before",
            "after",
        )];
        rules[0].host_glob = Some("*.example.com".into());
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\nX-Test: before\r\n\r\n"[..]);
        apply_request(&mut buf, &set, &ctx("GET", "other.com", "/"));
        assert!(String::from_utf8_lossy(&buf).contains("X-Test: before"));
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\nX-Test: before\r\n\r\n"[..]);
        apply_request(&mut buf, &set, &ctx("GET", "api.example.com", "/"));
        assert!(String::from_utf8_lossy(&buf).contains("X-Test: after"));
    }

    #[test]
    fn multiple_overlapping_replacements_keep_indices_valid() {
        let rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::Body,
            "ab",
            "XYZ",
        )];
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\n\r\nababab"[..]);
        apply_request(&mut buf, &set, &ctx("GET", "x", "/"));
        let body_pos = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body = &buf[body_pos..];
        assert_eq!(body, b"XYZXYZXYZ");
    }

    #[test]
    fn query_param_rewrite() {
        let rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::QueryParam { name: "q".into() },
            "secret",
            "REDACTED",
        )];
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(&b"GET /?q=secret&page=2 HTTP/1.1\r\nHost: x\r\n\r\n"[..]);
        apply_request(&mut buf, &set, &ctx("GET", "x", "/?q=secret&page=2"));
        assert!(String::from_utf8_lossy(&buf).contains("q=REDACTED"));
    }

    #[test]
    fn form_param_rewrite() {
        let rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::FormParam {
                name: "password".into(),
            },
            "hunter2",
            "REDACTED",
        )];
        let set = compile(&rules).unwrap();
        let body = b"user=root&password=hunter2&csrf=x";
        let mut buf = BytesMut::from(
            format!(
                "POST /login HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(body);
        apply_request(&mut buf, &set, &ctx("POST", "x", "/login"));
        let s = String::from_utf8_lossy(&buf);
        assert!(s.contains("password=REDACTED"));
        assert!(s.contains(&format!("Content-Length: {}\r\n", body.len() + 1)));
    }

    #[test]
    fn body_grow_recomputes_content_length() {
        let rules = vec![lit(
            RewriteDirection::Response,
            RewriteTarget::Body,
            "short",
            "MUCH_LONGER_REPLACEMENT",
        )];
        let set = compile(&rules).unwrap();
        let body = "short";
        let mut buf = BytesMut::from(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        apply_response(&mut buf, &set, &ctx_status("GET", "x", "/", 200));
        let s = String::from_utf8_lossy(&buf);
        let body_pos = s.find("\r\n\r\n").unwrap() + 4;
        let body_len = buf.len() - body_pos;
        assert!(s.contains(&format!("Content-Length: {body_len}")));
    }

    #[test]
    fn arc_swap_hot_reload() {
        let rules = SharedRules::new(ArcSwap::new(Arc::new(CompiledRewriteSet::default())));
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\nX-Test: original\r\n\r\n"[..]);
        // No rule installed yet — no rewrite.
        apply_request(&mut buf, &rules.load(), &ctx("GET", "x", "/"));
        assert!(String::from_utf8_lossy(&buf).contains("X-Test: original"));
        // Hot-swap a rule in.
        let new_set = compile(&[lit(
            RewriteDirection::Request,
            RewriteTarget::HeaderValue {
                name: "X-Test".into(),
            },
            "original",
            "swapped",
        )])
        .unwrap();
        rules.store(Arc::new(new_set));
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\nX-Test: original\r\n\r\n"[..]);
        apply_request(&mut buf, &rules.load(), &ctx("GET", "x", "/"));
        assert!(String::from_utf8_lossy(&buf).contains("X-Test: swapped"));
    }

    #[test]
    fn header_name_rewrite() {
        let rules = vec![lit(
            RewriteDirection::Request,
            RewriteTarget::HeaderName,
            "X-Old",
            "X-New",
        )];
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(&b"GET / HTTP/1.1\r\nX-Old: v\r\n\r\n"[..]);
        apply_request(&mut buf, &set, &ctx("GET", "x", "/"));
        assert!(String::from_utf8_lossy(&buf).contains("X-New: v"));
    }

    #[test]
    fn status_range_filters_response_rule() {
        let mut rules = vec![lit(
            RewriteDirection::Response,
            RewriteTarget::Body,
            "ok",
            "REDACTED",
        )];
        rules[0].status_min = Some(500);
        rules[0].status_max = Some(599);
        let set = compile(&rules).unwrap();
        let mut buf = BytesMut::from(&b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..]);
        apply_response(&mut buf, &set, &ctx_status("GET", "x", "/", 200));
        assert!(String::from_utf8_lossy(&buf).contains("ok"));
        let mut buf =
            BytesMut::from(&b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 2\r\n\r\nok"[..]);
        apply_response(&mut buf, &set, &ctx_status("GET", "x", "/", 502));
        let s = String::from_utf8_lossy(&buf);
        assert!(s.contains("REDACTED"));
    }
}
