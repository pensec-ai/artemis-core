use bytes::Bytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Http1,
    Http2,
    Http3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Request,
    Response,
}

/// A byte-range into the raw on-the-wire buffer. Never parsed into an owned
/// `HeaderMap` — preserves casing, duplicates, and invalid UTF-8.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderSlice {
    /// Offset of name in `raw`.
    pub name_start: u32,
    pub name_end: u32,
    /// Offset of value in `raw`.
    pub value_start: u32,
    pub value_end: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedView {
    pub start_line_end: u32,
    pub headers_end: u32,
    pub headers: Vec<HeaderSlice>,
    /// Method for requests (e.g. b"POST"); empty for responses.
    pub method_range: Option<(u32, u32)>,
    pub path_range: Option<(u32, u32)>,
    /// Status code for responses; None for requests.
    pub status_code: Option<u16>,
    pub reason_range: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub protocol: Protocol,
    pub direction: Direction,
    #[serde(with = "time::serde::iso8601")]
    pub timestamp: OffsetDateTime,
    pub latency_ms: Option<u32>,
}

/// The canonical in-memory type for any HTTP message this tool touches.
///
/// Invariant: `raw` is the byte-exact on-the-wire representation. Any edits
/// happen as patches against this buffer; the parsed view is lazy and
/// derived.
#[derive(Debug, Clone)]
pub struct RawHttp {
    pub raw: Bytes,
    pub parsed: Option<ParsedView>,
    pub meta: Meta,
}

impl RawHttp {
    pub fn new(raw: Bytes, meta: Meta) -> Self {
        Self {
            raw,
            parsed: None,
            meta,
        }
    }

    pub fn parse_request(&mut self) -> Result<(), httparse::Error> {
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut req = httparse::Request::new(&mut headers);
        let parsed = req.parse(&self.raw)?;
        if let httparse::Status::Complete(head_end) = parsed {
            let mut hdrs = Vec::with_capacity(req.headers.len());
            for h in req.headers.iter() {
                let name_start = offset_of(self.raw.as_ref(), h.name.as_bytes())?;
                let name_end = name_start + h.name.len();
                // An empty header value (e.g. `X-Empty:\r\n`) is legal HTTP but
                // has no bytes to locate — `offset_of` can't search for an empty
                // needle without panicking. Anchor it as a zero-width slice just
                // past the name; reconstruction then yields "" byte-faithfully.
                let (value_start, value_end) = if h.value.is_empty() {
                    (name_end as u32, name_end as u32)
                } else {
                    let vs = offset_of(self.raw.as_ref(), h.value)?;
                    (vs as u32, (vs + h.value.len()) as u32)
                };
                hdrs.push(HeaderSlice {
                    name_start: name_start as u32,
                    name_end: name_end as u32,
                    value_start,
                    value_end,
                });
            }
            let method_range = req.method.and_then(|m| {
                offset_of(self.raw.as_ref(), m.as_bytes())
                    .ok()
                    .map(|s| (s as u32, (s + m.len()) as u32))
            });
            let path_range = req.path.and_then(|p| {
                offset_of(self.raw.as_ref(), p.as_bytes())
                    .ok()
                    .map(|s| (s as u32, (s + p.len()) as u32))
            });
            let start_line_end = find_crlf(self.raw.as_ref(), 0).unwrap_or(head_end) as u32;
            self.parsed = Some(ParsedView {
                start_line_end,
                headers_end: head_end as u32,
                headers: hdrs,
                method_range,
                path_range,
                status_code: None,
                reason_range: None,
            });
        }
        Ok(())
    }
}

fn offset_of(haystack: &[u8], needle: &[u8]) -> Result<usize, httparse::Error> {
    // `windows(0)` panics, and locating an empty needle is meaningless anyway;
    // callers must handle the empty case before reaching here.
    if needle.is_empty() {
        return Err(httparse::Error::Token);
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .ok_or(httparse::Error::Token)
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    buf[from..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn meta() -> Meta {
        Meta {
            host: "example.com".into(),
            port: 443,
            tls: true,
            protocol: Protocol::Http1,
            direction: Direction::Request,
            timestamp: OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            latency_ms: Some(12),
        }
    }

    /// Slice `[start, end)` out of `raw` as a UTF-8 str. The whole point of
    /// the byte-offset view is that these ranges index back into the exact
    /// on-the-wire buffer, so this is how a consumer reconstructs a value.
    fn slice(raw: &[u8], range: (u32, u32)) -> &str {
        std::str::from_utf8(&raw[range.0 as usize..range.1 as usize]).unwrap()
    }

    #[test]
    fn parse_request_populates_method_path_and_header_ranges() {
        let raw = Bytes::from_static(
            b"POST /api/items HTTP/1.1\r\n\
              Host: example.com\r\n\
              Content-Type: application/json\r\n\
              Content-Length: 2\r\n\
              \r\n\
              {}",
        );
        let mut msg = RawHttp::new(raw.clone(), meta());
        msg.parse_request().expect("well-formed request parses");

        let view = msg.parsed.as_ref().expect("parsed view populated");
        assert_eq!(slice(&msg.raw, view.method_range.unwrap()), "POST");
        assert_eq!(slice(&msg.raw, view.path_range.unwrap()), "/api/items");
        // Requests carry no status / reason.
        assert_eq!(view.status_code, None);
        assert_eq!(view.reason_range, None);

        // Each header slice reconstructs name + value from the raw buffer,
        // with original casing intact.
        let hdrs: Vec<(&str, &str)> = view
            .headers
            .iter()
            .map(|h| {
                (
                    slice(&msg.raw, (h.name_start, h.name_end)),
                    slice(&msg.raw, (h.value_start, h.value_end)),
                )
            })
            .collect();
        assert_eq!(
            hdrs,
            vec![
                ("Host", "example.com"),
                ("Content-Type", "application/json"),
                ("Content-Length", "2"),
            ]
        );
        // start_line_end points at the CRLF after the request line.
        assert_eq!(
            &msg.raw[..view.start_line_end as usize],
            b"POST /api/items HTTP/1.1"
        );
    }

    #[test]
    fn parse_preserves_raw_bytes_and_is_idempotent() {
        let raw = Bytes::from_static(b"GET /x HTTP/1.1\r\nHost: h\r\nX-Mixed-Case: VaLuE\r\n\r\n");
        let mut msg = RawHttp::new(raw.clone(), meta());
        msg.parse_request().unwrap();
        // Byte preservation: parsing never rewrites the wire buffer.
        assert_eq!(
            msg.raw, raw,
            "raw buffer must be byte-identical after parse"
        );

        let first = msg.parsed.clone().unwrap();
        // Parse a second time: the derived view is stable (idempotent).
        msg.parse_request().unwrap();
        let second = msg.parsed.clone().unwrap();
        assert_eq!(first.headers_end, second.headers_end);
        assert_eq!(first.method_range, second.method_range);
        assert_eq!(first.path_range, second.path_range);
        assert_eq!(first.headers.len(), second.headers.len());
        for (a, b) in first.headers.iter().zip(second.headers.iter()) {
            assert_eq!((a.name_start, a.name_end), (b.name_start, b.name_end));
            assert_eq!((a.value_start, a.value_end), (b.value_start, b.value_end));
        }
    }

    #[test]
    fn empty_header_value_and_duplicate_names_are_captured() {
        // X-Empty has a zero-length value; the two X-Dup headers carry
        // distinct values so each slice resolves to its own bytes.
        let raw =
            Bytes::from_static(b"GET / HTTP/1.1\r\nX-Empty:\r\nX-Dup: one\r\nX-Dup: two\r\n\r\n");
        let mut msg = RawHttp::new(raw, meta());
        msg.parse_request().unwrap();
        let view = msg.parsed.as_ref().unwrap();

        let named: Vec<(&str, &str)> = view
            .headers
            .iter()
            .map(|h| {
                (
                    slice(&msg.raw, (h.name_start, h.name_end)),
                    slice(&msg.raw, (h.value_start, h.value_end)),
                )
            })
            .collect();
        assert_eq!(
            named,
            vec![("X-Empty", ""), ("X-Dup", "one"), ("X-Dup", "two")]
        );
        // Empty value => zero-width slice.
        assert_eq!(view.headers[0].value_start, view.headers[0].value_end);
    }

    #[test]
    fn chunked_transfer_encoding_header_and_body_are_preserved() {
        // httparse parses the head only; the chunked body must survive
        // byte-identically past headers_end.
        let raw = Bytes::from_static(
            b"POST /upload HTTP/1.1\r\n\
              Host: h\r\n\
              Transfer-Encoding: chunked\r\n\
              \r\n\
              4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        );
        let mut msg = RawHttp::new(raw.clone(), meta());
        msg.parse_request().unwrap();
        let view = msg.parsed.as_ref().unwrap();

        // The Transfer-Encoding header is captured by name + value.
        let te = view
            .headers
            .iter()
            .find(|h| slice(&msg.raw, (h.name_start, h.name_end)) == "Transfer-Encoding")
            .expect("Transfer-Encoding header present");
        assert_eq!(slice(&msg.raw, (te.value_start, te.value_end)), "chunked");

        // The chunked body sits untouched after the header terminator.
        let body = &msg.raw[view.headers_end as usize..];
        assert_eq!(body, b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");
    }

    #[test]
    fn partial_request_is_not_an_error_and_leaves_parsed_none() {
        // No CRLFCRLF terminator yet: httparse reports Partial, which the
        // parser treats as "not ready", NOT as a hard error, and must not
        // panic.
        let raw = Bytes::from_static(b"GET / HTTP/1.1\r\nHost: examp");
        let mut msg = RawHttp::new(raw, meta());
        assert!(msg.parse_request().is_ok());
        assert!(
            msg.parsed.is_none(),
            "incomplete head leaves no parsed view"
        );
    }

    #[test]
    fn malformed_request_returns_err_without_panicking() {
        // Invalid HTTP version token in the request line => httparse Err.
        let raw = Bytes::from_static(b"GET / NOPE/9.9\r\n\r\n");
        let mut msg = RawHttp::new(raw, meta());
        assert!(
            msg.parse_request().is_err(),
            "garbage version must surface as Err, not a panic"
        );
    }

    #[test]
    fn protocol_and_direction_serialize_snake_case() {
        assert_eq!(
            serde_json::to_string(&Protocol::Http1).unwrap(),
            "\"http1\""
        );
        assert_eq!(
            serde_json::to_string(&Protocol::Http2).unwrap(),
            "\"http2\""
        );
        assert_eq!(
            serde_json::to_string(&Protocol::Http3).unwrap(),
            "\"http3\""
        );
        assert_eq!(
            serde_json::to_string(&Direction::Request).unwrap(),
            "\"request\""
        );
        assert_eq!(
            serde_json::to_string(&Direction::Response).unwrap(),
            "\"response\""
        );
    }

    #[test]
    fn meta_round_trips_through_serde() {
        let m = meta();
        let json = serde_json::to_string(&m).unwrap();
        let back: Meta = serde_json::from_str(&json).unwrap();
        assert_eq!(back.host, m.host);
        assert_eq!(back.port, m.port);
        assert_eq!(back.tls, m.tls);
        assert_eq!(back.protocol, m.protocol);
        assert_eq!(back.direction, m.direction);
        assert_eq!(back.timestamp, m.timestamp);
        assert_eq!(back.latency_ms, m.latency_ms);
    }

    #[test]
    fn parsed_view_round_trips_through_serde() {
        let raw = Bytes::from_static(b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n");
        let mut msg = RawHttp::new(raw, meta());
        msg.parse_request().unwrap();
        let view = msg.parsed.unwrap();
        let json = serde_json::to_string(&view).unwrap();
        let back: ParsedView = serde_json::from_str(&json).unwrap();
        assert_eq!(back.headers_end, view.headers_end);
        assert_eq!(back.start_line_end, view.start_line_end);
        assert_eq!(back.method_range, view.method_range);
        assert_eq!(back.path_range, view.path_range);
        assert_eq!(back.headers.len(), view.headers.len());
    }
}
