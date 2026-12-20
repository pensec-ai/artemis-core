//! `ExchangeView` — a parsed, check-friendly view over one captured
//! request/response pair. Passive checks receive this; they never touch raw
//! bytes or the DB.

use bytes::Bytes;

/// Connection-level facts not reliably present in the request bytes
/// (origin-form request lines carry only the path).
#[derive(Debug, Clone)]
pub struct ExchangeMeta {
    pub exchange_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

/// Parsed view of a single HTTP exchange.
#[derive(Debug, Clone)]
pub struct ExchangeView {
    pub exchange_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    /// Request-target from the start line (path, optionally `?query`).
    pub target: String,
    pub req_headers: Vec<(String, String)>,
    pub req_body: Bytes,
    pub status: u16,
    pub resp_headers: Vec<(String, String)>,
    /// Response body with chunking and compression removed, as is `req_body`.
    pub resp_body: Bytes,
}

impl ExchangeView {
    /// Parse raw request + response buffers into a view. Returns `None` if the
    /// request start line can't be parsed; a malformed/absent response still
    /// yields a view (status 0, empty response) so request-only passive
    /// checks still run.
    pub fn parse(meta: ExchangeMeta, raw_request: &[u8], raw_response: &[u8]) -> Option<Self> {
        let (method, target, req_headers, req_body) = parse_request(raw_request)?;
        let (status, resp_headers, resp_body) = parse_response(raw_response);
        Some(ExchangeView {
            exchange_id: meta.exchange_id,
            scheme: meta.scheme,
            host: meta.host,
            port: meta.port,
            method,
            target,
            req_headers,
            req_body: decoded(raw_request, req_body),
            status,
            resp_headers,
            resp_body: decoded(raw_response, resp_body),
        })
    }

    /// Path portion of the target (everything before `?`).
    pub fn path(&self) -> &str {
        match self.target.split_once('?') {
            Some((p, _)) => p,
            None => &self.target,
        }
    }

    /// Raw query string (after `?`), if any.
    pub fn query(&self) -> Option<&str> {
        self.target.split_once('?').map(|(_, q)| q)
    }

    /// Decoded `(name, value)` query parameters.
    pub fn query_params(&self) -> Vec<(String, String)> {
        match self.query() {
            Some(q) => parse_query(q),
            None => Vec::new(),
        }
    }

    /// Absolute URL for this exchange (scheme://host[:port]/target), omitting
    /// the port when it's the scheme default.
    pub fn url(&self) -> String {
        let default = (self.scheme == "https" && self.port == 443)
            || (self.scheme == "http" && self.port == 80);
        if default {
            format!("{}://{}{}", self.scheme, self.host, self.target)
        } else {
            format!(
                "{}://{}:{}{}",
                self.scheme, self.host, self.port, self.target
            )
        }
    }

    /// Case-insensitive lookup of the first matching request header.
    pub fn req_header(&self, name: &str) -> Option<&str> {
        header_get(&self.req_headers, name)
    }

    /// Case-insensitive lookup of the first matching response header.
    pub fn resp_header(&self, name: &str) -> Option<&str> {
        header_get(&self.resp_headers, name)
    }

    /// Response body as a lossy UTF-8 string (for regex/text checks).
    pub fn resp_body_str(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.resp_body)
    }
}

/// The decoded body of `raw`, or nothing when the parser found no body.
fn decoded(raw: &[u8], body: &[u8]) -> Bytes {
    if body.is_empty() {
        Bytes::new()
    } else {
        artemis_core::decoded_body(raw).into()
    }
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

type ParsedRequest<'a> = (String, String, Vec<(String, String)>, &'a [u8]);

fn parse_request(raw: &[u8]) -> Option<ParsedRequest<'_>> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let n = match req.parse(raw) {
        Ok(httparse::Status::Complete(n)) => n,
        // Partial captures still give us the parsed prefix; treat the whole
        // buffer as headers with no body.
        Ok(httparse::Status::Partial) => raw.len(),
        Err(_) => return None,
    };
    let method = req.method?.to_string();
    let target = req.path?.to_string();
    let hdrs = collect_headers(req.headers);
    let body = raw.get(n..).unwrap_or(&[]);
    Some((method, target, hdrs, body))
}

fn parse_response(raw: &[u8]) -> (u16, Vec<(String, String)>, &[u8]) {
    if raw.is_empty() {
        return (0, Vec::new(), &[]);
    }
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(raw) {
        Ok(httparse::Status::Complete(n)) => {
            let status = resp.code.unwrap_or(0);
            let hdrs = collect_headers(resp.headers);
            (status, hdrs, raw.get(n..).unwrap_or(&[]))
        }
        Ok(httparse::Status::Partial) => {
            let status = resp.code.unwrap_or(0);
            let hdrs = collect_headers(resp.headers);
            (status, hdrs, &[])
        }
        Err(_) => (0, Vec::new(), &[]),
    }
}

fn collect_headers(headers: &[httparse::Header<'_>]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|h| !h.name.is_empty())
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect()
}

/// Parse an `a=1&b=2` query string into decoded pairs.
pub fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

/// Minimal application/x-www-form-urlencoded decode (`+` → space, `%XX`).
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> ExchangeMeta {
        ExchangeMeta {
            exchange_id: "ex1".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
        }
    }

    #[test]
    fn parses_request_and_response() {
        let req =
            b"GET /search?q=hello&lang=en HTTP/1.1\r\nHost: example.com\r\nUser-Agent: t\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
        let v = ExchangeView::parse(meta(), req, resp).unwrap();
        assert_eq!(v.method, "GET");
        assert_eq!(v.path(), "/search");
        assert_eq!(v.status, 200);
        assert_eq!(v.resp_header("content-type"), Some("text/html"));
        assert_eq!(v.resp_body_str(), "hello");
        let params = v.query_params();
        assert_eq!(
            params,
            vec![
                ("q".to_string(), "hello".to_string()),
                ("lang".to_string(), "en".to_string()),
            ]
        );
    }

    #[test]
    fn url_builds_without_default_port() {
        let req = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let v = ExchangeView::parse(meta(), req, b"").unwrap();
        assert_eq!(v.url(), "https://example.com/a");
        assert_eq!(v.status, 0, "empty response still yields a view");
    }

    #[test]
    fn url_decodes_query_values() {
        assert_eq!(
            parse_query("name=a%20b&x=1+2"),
            vec![
                ("name".to_string(), "a b".to_string()),
                ("x".to_string(), "1 2".to_string()),
            ]
        );
    }

    #[test]
    fn post_body_is_captured() {
        let req =
            b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\n\r\nuser=root";
        let v = ExchangeView::parse(meta(), req, b"").unwrap();
        assert_eq!(v.method, "POST");
        assert_eq!(&v.req_body[..], b"user=root");
    }

    #[test]
    fn garbage_request_returns_none() {
        assert!(ExchangeView::parse(meta(), b"\x00\x01not http", b"").is_none());
    }
}
