//! HTTP/1 body decoding for matching and display: chunked framing, then any
//! gzip / deflate / br / zstd layers. Bodies come from untrusted servers, so
//! every size is checked and decompressed output is capped. Nothing here is
//! used to change the bytes that are stored or sent by the tools.

use bytes::Bytes;
use std::borrow::Cow;
use std::io::Read;

/// Most bytes a single body may decompress to.
pub const MAX_DECODED_BODY: usize = 32 * 1024 * 1024;

/// More stacked codings than any real server uses.
const MAX_CODINGS: usize = 5;

/// zstd window limit for HTTP content (RFC 9659): 8 MiB.
const ZSTD_WINDOW_LOG_MAX: u32 = 23;

/// The body of an HTTP/1 message with transfer and content codings removed.
///
/// Best effort: a truncated or corrupt stream yields the part that decoded, an
/// unknown coding leaves the body at the layer reached, and output stops at
/// [`MAX_DECODED_BODY`]. A buffer with no header terminator has no body.
pub fn decoded_body(raw_http: &[u8]) -> Vec<u8> {
    let Some(head_end) = head_end(raw_http) else {
        return Vec::new();
    };
    let (head, body) = raw_http.split_at(head_end);
    decode_lossy(head, body, MAX_DECODED_BODY).into_owned()
}

/// An HTTP/1 response with its body decoded like [`decoded_body`] (at most
/// `limit` bytes of it) and its framing headers rewritten to match. Anything
/// that is not a coded response is returned unchanged.
pub fn decoded_response(raw_http: &[u8], limit: usize) -> Cow<'_, [u8]> {
    let Some((head, body)) = coded_response(raw_http) else {
        return Cow::Borrowed(raw_http);
    };
    match decode_lossy(head, body, limit) {
        Cow::Borrowed(_) => Cow::Borrowed(raw_http),
        Cow::Owned(decoded) => Cow::Owned(with_decoded_head(head, &decoded)),
    }
}

/// Decode a whole HTTP/1 response, rewriting the framing headers so head and
/// body stay consistent (`Content-Encoding` and `Transfer-Encoding` dropped,
/// `Content-Length` updated). All or nothing: a body that is malformed,
/// truncated, over [`MAX_DECODED_BODY`] or in an unknown coding is returned
/// untouched, so the result is always safe to forward. Requests are never
/// changed.
///
/// Returns `(bytes, was_decoded)`.
pub fn decode_http_blob(raw: &[u8]) -> (Bytes, bool) {
    let decoded = coded_response(raw)
        .and_then(|(head, body)| Some(with_decoded_head(head, &decode_strict(head, body)?)));
    match decoded {
        Some(out) => (Bytes::from(out), true),
        None => (Bytes::copy_from_slice(raw), false),
    }
}

/// Parse a chunk-size line (without its line ending), ignoring extensions.
/// `None` when it is not a plain hexadecimal number that fits in memory.
pub fn parse_chunk_size(line: &[u8]) -> Option<usize> {
    let digits = line.split(|b| *b == b';').next()?.trim_ascii();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    usize::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// Offset just past the blank line that ends the head. Bare LF line endings
/// are accepted, as clients do.
fn head_end(raw: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(nl) = raw[from..].iter().position(|b| *b == b'\n') {
        from += nl + 1;
        match &raw[from..] {
            [b'\n', ..] => return Some(from + 1),
            [b'\r', b'\n', ..] => return Some(from + 2),
            _ => {}
        }
    }
    None
}

/// Split a response that has a transfer or content coding and a body.
fn coded_response(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if !raw.starts_with(b"HTTP/") {
        return None;
    }
    let (head, body) = raw.split_at(head_end(raw)?);
    let codings = Codings::of(head);
    (!body.is_empty() && (codings.chunked || !codings.layers.is_empty())).then_some((head, body))
}

fn header_name(line: &[u8]) -> Option<&[u8]> {
    let colon = line.iter().position(|b| *b == b':')?;
    Some(line[..colon].trim_ascii())
}

fn head_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty())
}

struct Codings {
    chunked: bool,
    /// Compression layers in the order they were applied.
    layers: Vec<String>,
}

impl Codings {
    fn of(head: &[u8]) -> Self {
        let mut content = Vec::new();
        let mut transfer = Vec::new();
        for line in head_lines(head).skip(1) {
            let Some(name) = header_name(line) else {
                continue;
            };
            let list = if name.eq_ignore_ascii_case(b"content-encoding") {
                &mut content
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                &mut transfer
            } else {
                continue;
            };
            let colon = line.iter().position(|b| *b == b':').unwrap_or(0);
            let value = String::from_utf8_lossy(&line[colon + 1..]).to_ascii_lowercase();
            list.extend(
                value
                    .split(',')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty() && c != "identity"),
            );
        }
        let chunked = transfer.iter().any(|c| c == "chunked");
        transfer.retain(|c| c != "chunked");
        content.append(&mut transfer);
        Self {
            chunked,
            layers: content,
        }
    }
}

fn decode_lossy<'a>(head: &[u8], body: &'a [u8], limit: usize) -> Cow<'a, [u8]> {
    let codings = Codings::of(head);
    let mut out = Cow::Borrowed(body);
    if codings.chunked {
        let (dechunked, _) = dechunk(body);
        out = Cow::Owned(dechunked);
    }
    for (i, coding) in codings.layers.iter().enumerate().rev().take(MAX_CODINGS) {
        let cap = if i == 0 { limit } else { MAX_DECODED_BODY };
        match decompress(coding, &out, cap) {
            // Servers do label plain bodies as compressed: keep those readable.
            Some((decoded, complete)) if complete || !decoded.is_empty() => {
                out = Cow::Owned(decoded)
            }
            _ => break,
        }
    }
    if out.len() > limit {
        out = match out {
            Cow::Borrowed(b) => Cow::Borrowed(&b[..limit]),
            Cow::Owned(mut v) => {
                v.truncate(limit);
                Cow::Owned(v)
            }
        };
    }
    out
}

fn decode_strict(head: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let codings = Codings::of(head);
    if codings.layers.len() > MAX_CODINGS {
        return None;
    }
    let mut out = if codings.chunked {
        let (dechunked, complete) = dechunk(body);
        complete.then_some(dechunked)?
    } else {
        body.to_vec()
    };
    for coding in codings.layers.iter().rev() {
        let (decoded, complete) = decompress(coding, &out, MAX_DECODED_BODY)?;
        out = complete.then_some(decoded)?;
    }
    Some(out)
}

/// Join chunked data. The flag is false when the framing is malformed or cut
/// short; whatever follows the last good chunk is then kept as is.
fn dechunk(mut input: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len());
    loop {
        let parsed = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .and_then(|eol| Some((eol, parse_chunk_size(&input[..eol])?)));
        let Some((eol, size)) = parsed else {
            out.extend_from_slice(input);
            return (out, false);
        };
        let data = &input[eol + 2..];
        if size == 0 {
            return (out, true);
        }
        if data.len() < size {
            out.extend_from_slice(data);
            return (out, false);
        }
        let (chunk, rest) = data.split_at(size);
        out.extend_from_slice(chunk);
        let Some(next) = rest.strip_prefix(b"\r\n") else {
            out.extend_from_slice(rest);
            return (out, false);
        };
        input = next;
    }
}

/// Undo one compression layer. `None` for an unknown coding; the flag is false
/// when the stream was corrupt, truncated or larger than `cap`.
fn decompress(coding: &str, input: &[u8], cap: usize) -> Option<(Vec<u8>, bool)> {
    Some(match coding {
        "gzip" | "x-gzip" => {
            let all = read_capped(flate2::read::MultiGzDecoder::new(input), cap);
            if all.1 || all.0.len() >= cap {
                all
            } else {
                // Trailing junk after the first member is common; ignore it.
                read_capped(flate2::read::GzDecoder::new(input), cap)
            }
        }
        "deflate" => {
            // Meant to be zlib-wrapped, but some servers send a raw stream.
            let zlib = inflate(input, true, cap);
            if zlib.1 || zlib.0.len() >= cap {
                return Some(zlib);
            }
            let raw = inflate(input, false, cap);
            if raw.1 || zlib.0.is_empty() {
                raw
            } else {
                zlib
            }
        }
        "br" => read_capped(brotli::Decompressor::new(input, 4096), cap),
        "zstd" => {
            let mut decoder = zstd::stream::read::Decoder::with_buffer(input).ok()?;
            decoder.window_log_max(ZSTD_WINDOW_LOG_MAX).ok()?;
            read_capped(decoder, cap)
        }
        _ => return None,
    })
}

fn read_capped(reader: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let read = reader.take(cap as u64 + 1).read_to_end(&mut out);
    let complete = read.is_ok() && out.len() <= cap;
    out.truncate(cap);
    (out, complete)
}

/// flate2's zlib and deflate readers report a truncated stream as a clean end,
/// so drive the decompressor directly.
fn inflate(input: &[u8], zlib: bool, cap: usize) -> (Vec<u8>, bool) {
    let mut stream = flate2::Decompress::new(zlib);
    let mut out = Vec::new();
    loop {
        let before = (stream.total_in(), stream.total_out());
        out.reserve(16 * 1024);
        let rest = &input[stream.total_in() as usize..];
        let status = stream.decompress_vec(rest, &mut out, flate2::FlushDecompress::None);
        let stalled = before == (stream.total_in(), stream.total_out());
        let ended = matches!(status, Ok(flate2::Status::StreamEnd));
        if ended || stalled || status.is_err() || out.len() > cap {
            let complete = ended && out.len() <= cap;
            out.truncate(cap);
            return (out, complete);
        }
    }
}

fn with_decoded_head(head: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + body.len() + 32);
    for (i, line) in head_lines(head).enumerate() {
        let framing = i > 0
            && header_name(line).is_some_and(|n| {
                [
                    &b"content-encoding"[..],
                    b"transfer-encoding",
                    b"content-length",
                ]
                .iter()
                .any(|f| n.eq_ignore_ascii_case(f))
            });
        if !framing {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const PAGE: &[u8] = b"<html>hello world</html>";

    fn gzip(plain: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(plain).unwrap();
        enc.finish().unwrap()
    }

    fn zlib(plain: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(plain).unwrap();
        enc.finish().unwrap()
    }

    fn raw_deflate(plain: &[u8]) -> Vec<u8> {
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(plain).unwrap();
        enc.finish().unwrap()
    }

    fn br(plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        brotli::CompressorWriter::new(&mut out, 4096, 5, 22)
            .write_all(plain)
            .unwrap();
        out
    }

    fn zst(plain: &[u8]) -> Vec<u8> {
        zstd::encode_all(plain, 3).unwrap()
    }

    fn chunked(data: &[u8], size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for c in data.chunks(size) {
            out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            out.extend_from_slice(c);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
        out
    }

    fn message(headers: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 200 OK\r\n{headers}\r\n").into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn every_coding_decodes_with_and_without_chunking() {
        for (coding, body) in [
            ("gzip", gzip(PAGE)),
            ("x-gzip", gzip(PAGE)),
            ("deflate", zlib(PAGE)),
            ("deflate", raw_deflate(PAGE)),
            ("br", br(PAGE)),
            ("zstd", zst(PAGE)),
            ("identity", PAGE.to_vec()),
            ("gzip, br", br(&gzip(PAGE))),
        ] {
            let plain = message(&format!("Content-Encoding: {coding}\r\n"), &body);
            assert_eq!(decoded_body(&plain), PAGE, "{coding}");
            let wire = message(
                &format!("Content-Encoding: {coding}\r\nTransfer-Encoding: chunked\r\n"),
                &chunked(&body, 7),
            );
            assert_eq!(decoded_body(&wire), PAGE, "chunked {coding}");
            let (blob, was) = decode_http_blob(&wire);
            assert!(was);
            let text = String::from_utf8(blob.to_vec()).unwrap();
            assert!(text.ends_with("hello world</html>"), "{coding}: {text}");
            assert!(text.contains(&format!("Content-Length: {}\r\n", PAGE.len())));
            assert!(!text.to_ascii_lowercase().contains("-encoding"), "{text}");
        }
    }

    #[test]
    fn plain_responses_and_requests_are_untouched() {
        let resp = message("Content-Length: 24\r\n", PAGE);
        assert_eq!(decode_http_blob(&resp), (Bytes::from(resp.clone()), false));
        assert_eq!(decoded_body(&resp), PAGE);

        let mut req = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        req.extend(chunked(PAGE, 5));
        assert!(!decode_http_blob(&req).1);
        assert_eq!(decoded_body(&req), PAGE);

        let lf = b"HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n2\r\nok\r\n0\r\n\r\n";
        assert_eq!(decoded_body(lf), b"ok");

        // A HEAD response describes a body it does not carry.
        let head = message("Content-Encoding: gzip\r\nContent-Length: 512\r\n", b"");
        assert!(!decode_http_blob(&head).1);
    }

    #[test]
    fn hostile_chunk_sizes_do_not_panic() {
        for size in [
            "ffffffffffffffff",
            "fffffffffffffffe",
            "1ffffffffffffffff",
            "-1",
            "+5",
            "",
        ] {
            let wire = message(
                "Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n",
                format!("{size}\r\nhello").as_bytes(),
            );
            assert!(!decode_http_blob(&wire).1, "{size}");
            assert!(decoded_body(&wire).ends_with(b"hello"), "{size}");
        }
    }

    #[test]
    fn a_decompression_bomb_is_capped() {
        let zeros = vec![0u8; MAX_DECODED_BODY + 1024 * 1024];
        for (coding, body) in [
            ("gzip", gzip(&zeros)),
            ("deflate", zlib(&zeros)),
            ("br", br(&zeros)),
            ("zstd", zst(&zeros)),
        ] {
            let wire = message(&format!("Content-Encoding: {coding}\r\n"), &body);
            assert_eq!(decoded_body(&wire).len(), MAX_DECODED_BODY, "{coding}");
            assert_eq!(
                decode_http_blob(&wire),
                (Bytes::from(wire.clone()), false),
                "{coding}"
            );
            assert!(decoded_response(&wire, 1024).len() < 1200, "{coding}");
        }
    }

    #[test]
    fn a_truncated_stream_yields_what_decoded() {
        let long: Vec<u8> = (0..20_000u32)
            .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
            .collect();
        for (coding, body) in [
            ("gzip", gzip(&long)),
            ("deflate", zlib(&long)),
            ("br", br(&long)),
            ("zstd", zst(&long)),
        ] {
            let mut wire = message(&format!("Content-Encoding: {coding}\r\n"), &body);
            wire.truncate(wire.len() - 100);
            let got = decoded_body(&wire);
            assert!(!got.is_empty() && long.starts_with(&got), "{coding}");
            assert!(!decode_http_blob(&wire).1, "{coding}");
        }
    }

    #[test]
    fn mislabelled_and_unknown_codings_stay_readable() {
        for coding in ["gzip", "zstd", "compress"] {
            let wire = message(&format!("Content-Encoding: {coding}\r\n"), PAGE);
            assert_eq!(decoded_body(&wire), PAGE, "{coding}");
            assert!(!decode_http_blob(&wire).1, "{coding}");
        }
    }

    #[test]
    fn heads_with_many_or_binary_headers_still_decode() {
        let mut wire = b"HTTP/1.1 200 OK\r\nX-Raw: \xff\xfe\r\n".to_vec();
        for i in 0..150 {
            wire.extend_from_slice(format!("X-{i}: 1\r\n").as_bytes());
        }
        wire.extend_from_slice(b"Content-Encoding: gzip\r\n\r\n");
        wire.extend(gzip(PAGE));
        let (blob, was) = decode_http_blob(&wire);
        assert!(was);
        assert!(blob.ends_with(PAGE));
        assert!(blob.windows(2).any(|w| w == b"\xff\xfe"));
    }
}
