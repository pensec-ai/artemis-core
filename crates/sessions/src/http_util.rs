use bytes::Bytes;

/// Byte offset just past the end of the header block (`\r\n\r\n`), i.e. the
/// start of the body. Returns `None` if the terminator is absent.
fn body_start(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// The body slice of a raw HTTP message (empty if there is no body or no
/// header terminator).
pub fn body_slice(raw: &[u8]) -> &[u8] {
    match body_start(raw) {
        Some(p) => &raw[p..],
        None => &[],
    }
}

/// All values of a response header with the given (case-insensitive) name, in
/// order. Handles repeated headers (e.g. multiple `Set-Cookie`).
pub fn header_values(raw: &[u8], name: &str) -> Vec<String> {
    let head_end = body_start(raw).unwrap_or(raw.len());
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut headers);
    let _ = resp.parse(&raw[..head_end]);
    let mut out = Vec::new();
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case(name) {
            if let Ok(v) = std::str::from_utf8(h.value) {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// The first value of a request/response header, case-insensitive.
pub fn first_header(raw: &[u8], name: &str) -> Option<String> {
    header_values(raw, name).into_iter().next()
}

/// The request path (target) of a raw HTTP request, defaulting to `/`.
pub fn request_path(raw: &[u8]) -> String {
    let head_end = body_start(raw).unwrap_or(raw.len());
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(&raw[..head_end]);
    req.path.unwrap_or("/").to_string()
}

/// Insert a `Cookie:` header into a raw HTTP request, or replace the existing
/// one. Operates byte-exactly: the request line, header order, body, and CRLF
/// framing are preserved; only the `Cookie` line is added or rewritten.
pub fn splice_cookie_header(raw: &[u8], cookie_value: &str) -> Bytes {
    let (head, rest) = match body_start(raw) {
        // `rest` keeps the `\r\n\r\n` terminator and everything after it.
        Some(p) => (&raw[..p - 4], &raw[p - 4..]),
        None => (raw, &b""[..]),
    };

    // Split the head into CRLF-delimited lines (request line + headers).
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

    let new_line = format!("Cookie: {cookie_value}").into_bytes();
    let mut replaced = false;
    for line in lines.iter_mut().skip(1) {
        if line.len() >= 7 && line[..7].eq_ignore_ascii_case(b"cookie:") {
            *line = new_line.clone();
            replaced = true;
            break;
        }
    }
    if !replaced {
        // Insert right after the request line so it sits with the headers.
        let pos = if lines.is_empty() { 0 } else { 1 };
        lines.insert(pos, new_line);
    }

    let mut out = Vec::with_capacity(raw.len() + cookie_value.len() + 16);
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(line);
    }
    out.extend_from_slice(rest);
    Bytes::from(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splices_into_request_without_cookie() {
        let raw = b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n";
        let out = splice_cookie_header(raw, "sid=x");
        let s = String::from_utf8(out.to_vec()).unwrap();
        assert!(s.contains("\r\nCookie: sid=x\r\n"), "{s:?}");
        assert!(s.starts_with("GET /x HTTP/1.1\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn replaces_existing_cookie() {
        let raw = b"GET / HTTP/1.1\r\nHost: h\r\nCookie: old=1\r\n\r\n";
        let out = splice_cookie_header(raw, "sid=x");
        let s = String::from_utf8(out.to_vec()).unwrap();
        assert!(s.contains("Cookie: sid=x"), "{s:?}");
        assert!(!s.contains("old=1"), "{s:?}");
    }

    #[test]
    fn body_and_path_helpers() {
        let raw = b"POST /a/b HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(request_path(raw), "/a/b");
        assert_eq!(body_slice(raw), b"hello");
    }
}
