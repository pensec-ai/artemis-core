//! Reading one HTTP/1 response off a connection that may stay open after it.

use anyhow::{anyhow, Result};
use artemis_core::body::parse_chunk_size;
use bytes::{Buf, Bytes, BytesMut};
use std::io::ErrorKind;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Instant;

use crate::MAX_RESPONSE_BYTES;

/// Longest chunk-size or trailer line accepted before the framing is
/// considered broken.
const MAX_LINE: usize = 16 * 1024;

/// Read the final response to a `method` request, byte-exact from its status
/// line on. Interim 1xx responses are dropped. A peer that closes early,
/// cleanly or not, yields what arrived as long as the head is complete.
pub(crate) async fn read_response<R: AsyncRead + Unpin>(
    r: &mut R,
    method: &[u8],
    timeout: Duration,
) -> Result<Bytes> {
    let deadline = Instant::now() + timeout;
    let mut framing = Framing::new(method);
    let mut buf = BytesMut::new();
    let mut tmp = vec![0u8; 16 * 1024];
    loop {
        let n = match tokio::time::timeout_at(deadline, r.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            // TLS peers often skip close_notify, and servers that reject a
            // request early reset the connection after answering.
            Ok(Err(e))
                if framing.has_head()
                    && matches!(
                        e.kind(),
                        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                    ) =>
            {
                0
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Err(anyhow!("read timeout")),
        };
        if n == 0 {
            if buf.is_empty() {
                return Err(anyhow!("connection closed without a response"));
            }
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        let complete = framing.advance(&mut buf);
        // Hard ceiling, so a target cannot stream unbounded data into memory.
        if buf.len() >= MAX_RESPONSE_BYTES {
            buf.truncate(MAX_RESPONSE_BYTES);
            break;
        }
        if complete {
            break;
        }
    }
    Ok(buf.freeze())
}

/// Status code of a response that starts with a complete head.
pub(crate) fn status(raw: &[u8]) -> Option<u16> {
    head_end(raw, 0)?;
    status_code(raw)
}

fn status_code(head: &[u8]) -> Option<u16> {
    let line = head.split(|b| *b == b'\n').next()?;
    let mut parts = line
        .strip_prefix(b"HTTP/")?
        .split(u8::is_ascii_whitespace)
        .filter(|p| !p.is_empty());
    let code = parts.nth(1)?;
    (code.len() == 3).then(|| std::str::from_utf8(code).ok()?.parse().ok())?
}

/// Offset just past the blank line ending the head, searching from `from`.
fn head_end(buf: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while let Some(nl) = find_newline(buf, at) {
        at = nl + 1;
        match &buf[at..] {
            [b'\n', ..] => return Some(at + 1),
            [b'\r', b'\n', ..] => return Some(at + 2),
            _ => {}
        }
    }
    None
}

fn find_newline(buf: &[u8], from: usize) -> Option<usize> {
    buf.get(from..)?
        .iter()
        .position(|b| *b == b'\n')
        .map(|p| from + p)
}

#[derive(Debug, Clone, Copy)]
enum State {
    /// Looking for the end of the head; nothing before `from` ends it.
    Head {
        from: usize,
    },
    /// The body ends at this offset.
    Length(usize),
    /// A chunk-size line starts at this offset.
    ChunkSize(usize),
    /// Chunk data and its line ending run up to this offset.
    ChunkData(usize),
    /// A trailer line, or the final blank one, starts at this offset.
    Trailer(usize),
    /// No usable framing: the body runs until the peer closes.
    UntilClose,
    Done,
}

/// Tracks where a response ends as its bytes arrive. Each byte is examined a
/// bounded number of times, whatever the read sizes.
struct Framing {
    head_request: bool,
    connect_request: bool,
    content_length: Option<usize>,
    body_start: usize,
    state: State,
}

impl Framing {
    fn new(method: &[u8]) -> Self {
        Self {
            head_request: method == b"HEAD",
            connect_request: method == b"CONNECT",
            content_length: None,
            body_start: 0,
            state: State::Head { from: 0 },
        }
    }

    fn has_head(&self) -> bool {
        !matches!(self.state, State::Head { .. })
    }

    /// Consume what has arrived; true once the response is complete.
    fn advance(&mut self, buf: &mut BytesMut) -> bool {
        loop {
            match self.state {
                State::Head { from } => {
                    let Some(end) = head_end(buf, from) else {
                        // The blank line may straddle this read and the next.
                        self.state = State::Head {
                            from: buf.len().saturating_sub(3),
                        };
                        return false;
                    };
                    let status = status_code(buf);
                    if status.is_some_and(|s| (100..200).contains(&s) && s != 101) {
                        buf.advance(end);
                        self.state = State::Head { from: 0 };
                        continue;
                    }
                    self.state = self.body_state(&buf[..end], status);
                }
                State::Length(end) => {
                    if buf.len() < end {
                        return false;
                    }
                    self.state = State::Done;
                }
                State::ChunkSize(at) => {
                    let Some(nl) = find_newline(buf, at) else {
                        if buf.len() - at <= MAX_LINE {
                            return false;
                        }
                        self.state = self.unchunked();
                        continue;
                    };
                    self.state = match parse_chunk_size(&buf[at..nl]) {
                        Some(0) => State::Trailer(nl + 1),
                        Some(size) => State::ChunkData((nl + 3).saturating_add(size)),
                        None => self.unchunked(),
                    };
                }
                State::ChunkData(end) => {
                    if buf.len() < end {
                        return false;
                    }
                    self.state = if buf[..end].ends_with(b"\r\n") {
                        State::ChunkSize(end)
                    } else {
                        self.unchunked()
                    };
                }
                State::Trailer(at) => {
                    let Some(nl) = find_newline(buf, at) else {
                        if buf.len() - at <= MAX_LINE {
                            return false;
                        }
                        self.state = State::UntilClose;
                        continue;
                    };
                    self.state = if buf[at..nl].trim_ascii().is_empty() {
                        State::Done
                    } else {
                        State::Trailer(nl + 1)
                    };
                }
                State::UntilClose => return false,
                State::Done => return true,
            }
        }
    }

    fn body_state(&mut self, head: &[u8], status: Option<u16>) -> State {
        let Some(status) = status else {
            return State::UntilClose;
        };
        let tunnel = self.connect_request && (200..300).contains(&status);
        if self.head_request || tunnel || matches!(status, 101 | 204 | 304) {
            return State::Done;
        }
        let mut chunked = false;
        for line in head.split(|b| *b == b'\n').skip(1) {
            let Some(colon) = line.iter().position(|b| *b == b':') else {
                continue;
            };
            let name = line[..colon].trim_ascii();
            let value = String::from_utf8_lossy(line[colon + 1..].trim_ascii());
            if name.eq_ignore_ascii_case(b"content-length") && self.content_length.is_none() {
                self.content_length = value.parse().ok();
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                chunked |= value.to_ascii_lowercase().contains("chunked");
            }
        }
        self.body_start = head.len();
        if chunked {
            State::ChunkSize(head.len())
        } else {
            self.unchunked()
        }
    }

    /// Framing when the body is not (validly) chunked.
    fn unchunked(&self) -> State {
        match self.content_length {
            Some(n) => State::Length(self.body_start.saturating_add(n)),
            None => State::UntilClose,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feed `wire` in `step`-byte pieces; returns the bytes kept once complete.
    fn feed(method: &[u8], wire: &[u8], step: usize) -> Option<Vec<u8>> {
        let mut framing = Framing::new(method);
        let mut buf = BytesMut::new();
        for piece in wire.chunks(step) {
            buf.extend_from_slice(piece);
            if framing.advance(&mut buf) {
                return Some(buf.to_vec());
            }
        }
        None
    }

    #[test]
    fn complete_only_at_the_real_end_for_any_read_size() {
        let cases: [(&[u8], &[u8]); 8] = [
            (b"HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"),
            (b"GET", b"HTTP/1.1 204 No Content\r\n\r\n"),
            (b"GET", b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n"),
            (b"GET", b"HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            (b"GET", b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"),
            (b"GET", b"HTTP/1.1 200 OK\nContent-Length: 2\n\nok"),
            (
                b"GET",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n\
                  A;x=1\r\n10\r\n\r\n0\r\n\r\r\n3\r\n0\r\n\r\n0\r\nX-T: 1\r\n\r\n",
            ),
            // Labelled chunked but not chunked: Content-Length still works.
            (
                b"GET",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 7\r\n\r\nhello\r\n",
            ),
        ];
        for (method, wire) in cases {
            for step in [1, 2, 3, 7, wire.len()] {
                let label = String::from_utf8_lossy(wire);
                assert_eq!(
                    feed(method, wire, step).as_deref(),
                    Some(wire),
                    "{step}: {label}"
                );
                assert_eq!(feed(method, &wire[..wire.len() - 1], step), None, "{label}");
            }
        }
    }

    #[test]
    fn hostile_sizes_neither_panic_nor_complete() {
        for framing in [
            "Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx",
            "Transfer-Encoding: chunked\r\n\r\n-1\r\nx",
            "Content-Length: 18446744073709551615\r\n\r\nx",
            "Content-Length: nope\r\n\r\nx",
        ] {
            let wire = format!("HTTP/1.1 200 OK\r\n{framing}");
            assert_eq!(feed(b"GET", wire.as_bytes(), 1), None, "{framing}");
        }
    }

    #[test]
    fn status_needs_a_full_http_head() {
        assert_eq!(status(b"HTTP/1.1 404 Not Found\r\n\r\n"), Some(404));
        assert_eq!(status(b"HTTP/1.0 200\r\n\r\n"), Some(200));
        for bad in [
            &b"HTTP/1.1 200 OK\r\n"[..],
            b"SSH-2.0 200 x\r\n\r\n",
            b"HTTP/1.1 OK\r\n\r\n",
            b"",
        ] {
            assert_eq!(status(bad), None);
        }
    }
}
