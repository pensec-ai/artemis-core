use anyhow::{anyhow, Result};
use artemis_core::ToolSource;
use artemis_sendengine::{SendEngine, SendRequest, SendResponse};
use bytes::Bytes;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

use crate::http_util::{body_slice, first_header, request_path};
use crate::jar::CookieJar;

/// Pull a token out of a step's response.
///
/// `from` selects the source:
/// * `set-cookie` — the value of the cookie named `name`.
/// * `header:<name>` — the value of response header `<name>`.
/// * `body_regex:<re>` — the first capture group of `<re>` against the body
///   (or the whole match if the regex has no capture groups).
///
/// The extracted value is stored under the variable name `into`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extract {
    pub from: String,
    #[serde(default)]
    pub name: String,
    pub into: String,
}

/// Splice a previously-extracted variable into *this* step's request.
///
/// `location` selects where:
/// * `header:<name>` — set request header `<name>` to the value.
/// * `body_replace:<placeholder>` — replace every `<placeholder>` in the request
///   and update `Content-Length`.
/// * `query:<param>` — set `?<param>=<value>` (URL-encoded) on the request target,
///   replacing the parameter if it is already there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inject {
    pub var: String,
    pub location: String,
}

/// One request in a macro, with its extract/inject rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroStep {
    pub seq: u32,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Byte-exact request template (start-line + CRLF headers + CRLFCRLF + body).
    pub raw: Bytes,
    pub extract: Vec<Extract>,
    pub inject: Vec<Inject>,
}

/// An ordered, named sequence of [`MacroStep`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Macro {
    pub id: Uuid,
    pub name: String,
    pub steps: Vec<MacroStep>,
}

/// The outcome of replaying a macro: the variables harvested along the way and
/// the resulting cookie jar.
#[derive(Debug, Clone, Default)]
pub struct ReplayResult {
    pub vars: HashMap<String, String>,
    pub jar: CookieJar,
}

impl Macro {
    /// Replay every step in `seq` order through `engine`, threading extracted
    /// variables and harvested cookies forward. Steps are sent with
    /// `session_rule: None` to avoid recursing back into session handling.
    pub async fn replay(&self, engine: &SendEngine) -> Result<ReplayResult> {
        let mut steps: Vec<&MacroStep> = self.steps.iter().collect();
        steps.sort_by_key(|s| s.seq);

        let mut out = ReplayResult::default();
        for step in steps {
            let mut raw = step.raw.to_vec();
            for inj in &step.inject {
                if let Some(value) = out.vars.get(&inj.var) {
                    raw = apply_inject(&raw, &inj.location, value)?;
                }
            }
            if let Some(cookie) = out.jar.cookie_header(&step.host, &request_path(&raw)) {
                raw = crate::http_util::splice_cookie_header(&raw, &cookie).to_vec();
            }

            let req = SendRequest {
                scheme: step.scheme.clone(),
                host: step.host.clone(),
                port: step.port,
                raw: Bytes::from(raw),
                timeout: Duration::from_secs(30),
                source: ToolSource::Headless,
                session_rule: None,
            };
            let resp = engine.send(req).await?;

            out.jar.parse_set_cookie(&resp.raw, &step.host);
            for ex in &step.extract {
                if let Some(value) = extract_value(ex, &resp, &out.jar) {
                    out.vars.insert(ex.into.clone(), value);
                }
            }
        }
        Ok(out)
    }
}

/// Splice a value into a request per an inject `location`.
fn apply_inject(raw: &[u8], location: &str, value: &str) -> Result<Vec<u8>> {
    if let Some(header) = location.strip_prefix("header:") {
        return Ok(set_request_header(raw, header, value));
    }
    if let Some(placeholder) = location.strip_prefix("body_replace:") {
        return Ok(replace_placeholder(raw, placeholder, value));
    }
    if let Some(param) = location.strip_prefix("query:") {
        return set_query_param(raw, param, value);
    }
    Err(anyhow!("unknown inject location {location:?}"))
}

/// Replace `placeholder` throughout the request, keeping the body framing valid.
/// A request without the placeholder is returned as recorded.
fn replace_placeholder(raw: &[u8], placeholder: &str, value: &str) -> Vec<u8> {
    // A placeholder can span chunks, so match against the joined body.
    let dechunked = dechunk(raw);
    let plain = dechunked.as_deref().unwrap_or(raw);
    let out = replace_bytes(plain, placeholder.as_bytes(), value.as_bytes());
    if out == plain {
        return raw.to_vec();
    }
    let body_len = body_slice(&out).len();
    let framed_by_length = !has_header(&out, "transfer-encoding")
        && (body_len > 0 || has_header(&out, "content-length"));
    if framed_by_length {
        return set_request_header(&out, "Content-Length", &body_len.to_string());
    }
    out
}

/// A chunked request rewritten with a `Content-Length`. `None` when it is not
/// chunked, or is also compressed and so cannot be matched as text.
fn dechunk(raw: &[u8]) -> Option<Vec<u8>> {
    if !has_header(raw, "transfer-encoding") || has_header(raw, "content-encoding") {
        return None;
    }
    let body = artemis_core::decoded_body(raw);
    let head_len = raw.len() - body_slice(raw).len();
    let mut out = Vec::with_capacity(raw.len());
    for line in raw[..head_len - 2].split_inclusive(|b| *b == b'\n') {
        if !is_header_line(line, "transfer-encoding") {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body);
    Some(set_request_header(
        &out,
        "Content-Length",
        &body.len().to_string(),
    ))
}

fn is_header_line(line: &[u8], name: &str) -> bool {
    line.len() > name.len()
        && line[..name.len()].eq_ignore_ascii_case(name.as_bytes())
        && line[name.len()] == b':'
}

/// Whether the request has header `name`.
fn has_header(raw: &[u8], name: &str) -> bool {
    let Some(head_len) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    raw[..head_len]
        .split(|b| *b == b'\n')
        .skip(1)
        .any(|line| is_header_line(line, name))
}

fn replace_bytes(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut rest = haystack;
    while let Some(at) = rest.windows(needle.len()).position(|w| w == needle) {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(with);
        rest = &rest[at + needle.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// Set or replace a request header (byte-level, preserving the rest).
fn set_request_header(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let (head, rest) = raw.split_at(head_end);

    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < head.len() {
        if &head[i..i + 2] == b"\r\n" {
            lines.push(head[start..i].to_vec());
            start = i + 2;
            i += 2;
        } else {
            i += 1;
        }
    }
    lines.push(head[start..].to_vec());

    let prefix = format!("{name}:").into_bytes();
    let new_line = format!("{name}: {value}").into_bytes();
    let mut replaced = false;
    for line in lines.iter_mut().skip(1) {
        if line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(&prefix) {
            *line = new_line.clone();
            replaced = true;
            break;
        }
    }
    if !replaced {
        let pos = if lines.is_empty() { 0 } else { 1 };
        lines.insert(pos, new_line);
    }

    let mut out = Vec::with_capacity(raw.len() + value.len() + name.len() + 4);
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(line);
    }
    out.extend_from_slice(rest);
    out
}

/// Set a query parameter on the request target: the first occurrence is
/// replaced in place and any others dropped; a new one goes at the end.
fn set_query_param(raw: &[u8], param: &str, value: &str) -> Result<Vec<u8>> {
    let first_crlf = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| anyhow!("no request line"))?;
    let request_line = std::str::from_utf8(&raw[..first_crlf])?;
    let mut parts = request_line.splitn(3, ' ');
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let encoded = format!("{}={}", encode_query(param), encode_query(value));
    let mut pairs: Vec<&str> = Vec::new();
    let mut placed = false;
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
    {
        let is_param = url::form_urlencoded::parse(pair.as_bytes()).any(|(name, _)| name == param);
        if !is_param {
            pairs.push(pair);
        } else if !placed {
            pairs.push(&encoded);
            placed = true;
        }
    }
    if !placed {
        pairs.push(&encoded);
    }
    let new_query = pairs.join("&");
    let new_line = format!("{method} {path}?{new_query} {version}");

    let mut out = Vec::with_capacity(raw.len() + value.len() + param.len() + 2);
    out.extend_from_slice(new_line.as_bytes());
    out.extend_from_slice(&raw[first_crlf..]);
    Ok(out)
}

fn encode_query(text: &str) -> String {
    // `%20` is read as a space everywhere; `+` only in form-style queries.
    url::form_urlencoded::byte_serialize(text.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// Pull one value out of a response per an [`Extract`] rule.
fn extract_value(ex: &Extract, resp: &SendResponse, jar: &CookieJar) -> Option<String> {
    if ex.from == "set-cookie" {
        return jar.get(&ex.name).map(|v| v.to_string());
    }
    if let Some(header) = ex.from.strip_prefix("header:") {
        return first_header(&resp.raw, header);
    }
    if let Some(pattern) = ex.from.strip_prefix("body_regex:") {
        let re = Regex::new(pattern).ok()?;
        let body = artemis_core::decoded_body(&resp.raw);
        let text = String::from_utf8_lossy(&body);
        let caps = re.captures(&text)?;
        // Prefer the first capture group; fall back to the whole match.
        return caps
            .get(1)
            .or_else(|| caps.get(0))
            .map(|m| m.as_str().to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(body: &str) -> SendResponse {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        SendResponse {
            status: 200,
            raw: Bytes::from(raw.into_bytes()),
            latency_ms: 1,
        }
    }

    #[test]
    fn body_regex_extract_then_header_inject() {
        // Step 1 response carries csrf=ABC in the body.
        let r = resp("<input name=csrf value=csrf=ABC>");
        let ex = Extract {
            from: "body_regex:csrf=([A-Z]+)".into(),
            name: String::new(),
            into: "csrf".into(),
        };
        let jar = CookieJar::new();
        let val = extract_value(&ex, &r, &jar).unwrap();
        assert_eq!(val, "ABC");

        // Inject it into step 2's request as a header.
        let raw = b"POST /step2 HTTP/1.1\r\nHost: h\r\n\r\n";
        let injected = apply_inject(raw, "header:X-CSRF-Token", &val).unwrap();
        let s = String::from_utf8(injected).unwrap();
        assert!(s.contains("X-CSRF-Token: ABC"), "{s}");
    }

    #[test]
    fn body_replace_inject() {
        let raw = b"POST /login HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\ntoken=__T__";
        let out = apply_inject(raw, "body_replace:__T__", "ZZZ").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.ends_with("token=ZZZ"), "{s}");
    }

    #[test]
    fn query_param_inject() {
        let raw = b"GET /search HTTP/1.1\r\nHost: h\r\n\r\n";
        let out = set_query_param(raw, "tok", "ABC").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("GET /search?tok=ABC HTTP/1.1\r\n"), "{s}");

        let raw2 = b"GET /search?q=1 HTTP/1.1\r\nHost: h\r\n\r\n";
        let out2 = set_query_param(raw2, "tok", "ABC").unwrap();
        let s2 = String::from_utf8(out2).unwrap();
        assert!(
            s2.starts_with("GET /search?q=1&tok=ABC HTTP/1.1\r\n"),
            "{s2}"
        );
    }

    #[test]
    fn body_replace_updates_content_length() {
        let raw = b"POST /login HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\ntoken=__T__";
        let out = apply_inject(raw, "body_replace:__T__", "a-longer-value").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("\r\nContent-Length: 20\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\ntoken=a-longer-value"), "{s}");

        // Without a match the request is sent as recorded.
        assert_eq!(apply_inject(raw, "body_replace:nope", "x").unwrap(), raw);
    }

    #[test]
    fn body_replace_keeps_binary_bytes() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\xfeT\x00";
        let out = apply_inject(raw, "body_replace:T", "ok").unwrap();
        assert!(out.ends_with(b"Content-Length: 5\r\n\r\n\xff\xfeok\x00"));
    }

    #[test]
    fn body_replace_reframes_a_chunked_request() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nt=_\r\n2\r\n_T\r\n0\r\n\r\n";
        let out = apply_inject(raw, "body_replace:__T", "abcdef").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("Transfer-Encoding"), "{s}");
        assert!(s.contains("\r\nContent-Length: 8\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\nt=abcdef"), "{s}");
        assert_eq!(apply_inject(raw, "body_replace:nope", "x").unwrap(), raw);
    }

    #[test]
    fn query_inject_replaces_and_encodes() {
        let raw = b"GET /s?a=1&tok=OLD&b=%20x&tok=OLD2 HTTP/1.1\r\nHost: h\r\n\r\n";
        let out = apply_inject(raw, "query:tok", "a b&c=d/\u{e9}+").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(
            s.starts_with("GET /s?a=1&tok=a%20b%26c%3Dd%2F%C3%A9%2B&b=%20x HTTP/1.1\r\n"),
            "{s}"
        );
    }

    #[test]
    fn body_regex_reads_a_chunked_response() {
        let r = SendResponse {
            status: 200,
            raw: Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\ncsrf=AB\r\n3\r\nCD;\r\n0\r\n\r\n",
            ),
            latency_ms: 1,
        };
        let ex = Extract {
            from: "body_regex:csrf=([A-Z]+);".into(),
            name: String::new(),
            into: "csrf".into(),
        };
        assert_eq!(
            extract_value(&ex, &r, &CookieJar::new()).as_deref(),
            Some("ABCD")
        );
    }
}
