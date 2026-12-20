//! Helpers to bridge `hyper::Request<Bytes>` / `hyper::Response<Bytes>` to
//! the rest of the proxy, which works on H/1-shaped wire bytes.
//!
//! HPACK guarantees lowercase header names — there's no way to preserve a
//! client's original casing when relaying through hyper's H/2 layer. We
//! accept that and mark the on-the-wire `Meta::protocol` as `Http2` so
//! consumers (Repeater replay, byte-exact comparison) treat the bytes as
//! reconstruction-only.
//!
//! Forbidden / hop-by-hop headers are stripped on H/1→H/2 because hyper
//! rejects them in `Request<Bytes>` if we don't.

use crate::http1::{dechunk, head_len, Head};
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};

const FORBIDDEN_H2: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Build an H/1-shaped request head from an h2 request. The `:method` /
/// `:path` / `:authority` pseudo-headers become the request line and `Host`.
pub(crate) fn request_head(req: &http::request::Parts) -> BytesMut {
    let mut out = BytesMut::with_capacity(256 + req.headers.len() * 32);
    let path_and_query = req.uri.path_and_query().map_or("/", |p| p.as_str());
    out.extend_from_slice(req.method.as_str().as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(path_and_query.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    if !req.headers.contains_key(http::header::HOST) {
        if let Some(authority) = req.uri.authority() {
            push_line(&mut out, b"Host", authority.as_str().as_bytes());
        }
    }
    for name in req.headers.keys() {
        let values = req.headers.get_all(name).iter();
        if name == http::header::COOKIE {
            // h2 clients split cookies into several headers for compression;
            // HTTP/1 allows only one (RFC 9113 section 8.2.3).
            let joined = values
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>()
                .join(&b"; "[..]);
            push_line(&mut out, b"cookie", &joined);
            continue;
        }
        for value in values {
            push_line(&mut out, name.as_str().as_bytes(), value.as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn push_line(out: &mut BytesMut, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// Build H/1-shaped request bytes from an h2 hyper Request<Bytes>.
pub fn reconstruct_h1_from_h2_request(req: &Request<Bytes>) -> Bytes {
    let (parts, body) = req.clone().into_parts();
    let mut out = request_head(&parts);
    out.extend_from_slice(&body);
    out.freeze()
}

/// Reverse: build an h2 Request<Bytes> from H/1-shaped bytes. Strips
/// forbidden / hop-by-hop headers and lowercases header names (HPACK is
/// case-insensitive but hyper rejects mixed-case names on h2). `:authority` is
/// the `Host` header, or `authority` without one.
pub fn build_h2_request_from_bytes(
    bytes: &[u8],
    scheme: &str,
    authority: &str,
) -> Result<Request<Bytes>> {
    let head_end = head_len(bytes).ok_or_else(|| anyhow!("no head terminator"))?;
    let req = Head::request(&bytes[..head_end])?;
    let body = Bytes::copy_from_slice(&bytes[head_end..]);
    let host = req
        .values("host")
        .next()
        .and_then(|h| std::str::from_utf8(h).ok())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .unwrap_or(authority);

    let path = &req.target;
    let uri: Uri = if path.starts_with("http://") || path.starts_with("https://") {
        path.parse()?
    } else {
        format!("{scheme}://{host}{path}").parse()?
    };

    let mut builder = Request::builder()
        .method(req.method.parse::<Method>()?)
        .uri(uri)
        .version(Version::HTTP_2);
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        // `te: trailers` is the one form h2 allows; gRPC servers require it.
        let allowed_te = lower == "te" && value.eq_ignore_ascii_case(b"trailers");
        if (FORBIDDEN_H2.contains(&lower.as_str()) && !allowed_te) || lower == "host" {
            continue;
        }
        builder = builder.header(
            HeaderName::try_from(lower)?,
            HeaderValue::from_bytes(value)?,
        );
    }
    Ok(builder.body(body)?)
}

/// Build an H/1-shaped head from an h2 response. We don't get to preserve
/// original header casing.
pub(crate) fn response_head(resp: &http::response::Parts) -> BytesMut {
    let mut out = BytesMut::with_capacity(256 + resp.headers.len() * 32);
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(resp.status.as_str().as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(resp.status.canonical_reason().unwrap_or("").as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in &resp.headers {
        push_line(&mut out, name.as_str().as_bytes(), value.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Reverse: build an h2 Response<Bytes> from H/1-shaped bytes. Headers are
/// lowercased, and those h2 cannot carry are dropped. Chunked framing is
/// removed from the body.
pub fn build_h2_response_from_bytes(bytes: &[u8]) -> Result<Response<Bytes>> {
    let head_end = head_len(bytes).ok_or_else(|| anyhow!("no head terminator"))?;
    let resp = Head::response(&bytes[..head_end])?;
    let raw_body = &bytes[head_end..];
    let body = if resp.chunked() {
        dechunk(raw_body)
    } else {
        None
    }
    .unwrap_or_else(|| Bytes::copy_from_slice(raw_body));
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(resp.code)?)
        .version(Version::HTTP_2);
    for (name, value) in &resp.headers {
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN_H2.contains(&lower.as_str()) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(lower), HeaderValue::from_bytes(value))
        {
            builder = builder.header(name, value);
        }
    }
    Ok(builder.body(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_request_modulo_casing() {
        let req = Request::builder()
            .method("POST")
            .uri("https://example.com/api/login?id=1")
            .version(Version::HTTP_2)
            .header("user-agent", "test")
            .header("content-type", "application/json")
            .body(Bytes::from_static(b"{\"k\":1}"))
            .unwrap();
        let h1 = reconstruct_h1_from_h2_request(&req);
        let s = String::from_utf8_lossy(&h1);
        assert!(s.starts_with("POST /api/login?id=1 HTTP/1.1\r\n"));
        assert!(s.contains("Host: example.com"));
        assert!(s.contains("user-agent: test"));
        // Round trip back into h2.
        let h2 = build_h2_request_from_bytes(&h1, "https", "example.com").unwrap();
        assert_eq!(h2.method(), "POST");
        assert_eq!(h2.uri().path(), "/api/login");
        assert_eq!(h2.body(), &Bytes::from_static(b"{\"k\":1}"));
    }

    #[test]
    fn forbidden_headers_stripped_on_h1_to_h2() {
        let h1 = b"GET / HTTP/1.1\r\n\
                   Host: x\r\n\
                   Connection: close\r\n\
                   Keep-Alive: timeout=5\r\n\
                   Transfer-Encoding: chunked\r\n\
                   Upgrade: h2c\r\n\
                   X-Allowed: yes\r\n\
                   \r\n";
        let req = build_h2_request_from_bytes(h1, "https", "x").unwrap();
        let names: Vec<_> = req
            .headers()
            .keys()
            .map(|k| k.as_str().to_string())
            .collect();
        assert!(
            names.contains(&"x-allowed".to_string()),
            "names = {names:?}"
        );
        for forbidden in [
            "connection",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
            "host",
        ] {
            assert!(
                !names.contains(&forbidden.to_string()),
                "{forbidden} not stripped"
            );
        }
    }

    #[test]
    fn response_round_trip() {
        let (parts, _) = Response::builder()
            .status(404)
            .header("content-type", "text/plain")
            .body(())
            .unwrap()
            .into_parts();
        let mut h1 = response_head(&parts);
        h1.extend_from_slice(b"not found");
        let s = String::from_utf8_lossy(&h1);
        assert!(s.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(s.contains("content-type: text/plain"));
        assert!(s.ends_with("not found"));
        let back = build_h2_response_from_bytes(&h1).unwrap();
        assert_eq!(back.status().as_u16(), 404);
        assert_eq!(&back.body()[..], b"not found");
    }

    #[test]
    fn chunked_response_body_is_unframed() {
        let h1 =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX: 1\r\n\r\n";
        let resp = build_h2_response_from_bytes(h1).unwrap();
        assert_eq!(&resp.body()[..], b"hi");
        assert!(resp.headers().is_empty());
    }

    #[test]
    fn host_becomes_authority_and_cookies_are_joined() {
        let req = Request::builder()
            .uri("https://example.com:8443/")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(Bytes::new())
            .unwrap();
        let h1 = reconstruct_h1_from_h2_request(&req);
        let s = String::from_utf8_lossy(&h1);
        assert!(s.contains("Host: example.com:8443\r\n"), "{s}");
        assert!(s.contains("cookie: a=1; b=2\r\n"), "{s}");
        let h2 = build_h2_request_from_bytes(&h1, "https", "other").unwrap();
        assert_eq!(h2.uri().authority().unwrap(), "example.com:8443");
    }

    #[test]
    fn pseudo_headers_are_skipped() {
        let req = Request::builder()
            .method("GET")
            .uri("https://example.com/x")
            .version(Version::HTTP_2)
            .body(Bytes::new())
            .unwrap();
        let h1 = reconstruct_h1_from_h2_request(&req);
        let s = String::from_utf8_lossy(&h1);
        assert!(!s.contains(":method"));
        assert!(!s.contains(":path"));
    }
}
