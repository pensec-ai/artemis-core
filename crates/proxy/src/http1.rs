//! HTTP/1 head parsing and body framing.
//!
//! [`BodyDecoder`] does no I/O: callers append whatever arrived to a buffer and
//! pull pieces out, so the same code streams a body, buffers one, and checks
//! one already in memory. Sizes come from untrusted peers and are only ever
//! counted down, never allocated.

use anyhow::{anyhow, bail, Result};
use bytes::{Bytes, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Largest request or response head accepted.
pub(crate) const MAX_HEAD: usize = 256 * 1024;
const MAX_HEADERS: usize = 4096;
/// Largest chunk-size or trailer line accepted.
const MAX_CHUNK_LINE: usize = 64 * 1024;
const READ_SIZE: usize = 32 * 1024;

/// A parsed request or response head. `code` is 0 for requests; `method` and
/// `target` are empty for responses.
#[derive(Debug)]
pub(crate) struct Head {
    pub method: String,
    pub target: String,
    pub code: u16,
    /// HTTP/1.1 or later.
    pub http11: bool,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl Head {
    pub fn request(head: &[u8]) -> Result<Self> {
        with_headers(|headers| {
            let mut req = httparse::Request::new(headers);
            let status = req.parse(head)?;
            Ok(status.is_complete().then(|| Head {
                method: req.method.unwrap_or("").to_string(),
                target: req.path.unwrap_or("").to_string(),
                code: 0,
                http11: req.version == Some(1),
                headers: owned(req.headers),
            }))
        })
    }

    /// Tolerates the header mistakes browsers tolerate.
    pub fn response(head: &[u8]) -> Result<Self> {
        let mut config = httparse::ParserConfig::default();
        config
            .allow_spaces_after_header_name_in_responses(true)
            .allow_obsolete_multiline_headers_in_responses(true)
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .ignore_invalid_headers_in_responses(true);
        with_headers(|headers| {
            let mut resp = httparse::Response::new(headers);
            let status = config.parse_response(&mut resp, head)?;
            Ok(status.is_complete().then(|| Head {
                method: String::new(),
                target: String::new(),
                code: resp.code.unwrap_or(0),
                http11: resp.version == Some(1),
                headers: owned(resp.headers),
            }))
        })
    }

    pub fn values<'a>(&'a self, name: &'a str) -> impl DoubleEndedIterator<Item = &'a [u8]> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// Whether a comma-separated header contains `token`.
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.values(name).any(|v| {
            v.split(|b| *b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
        })
    }

    pub fn chunked(&self) -> bool {
        self.values("transfer-encoding").any(|v| {
            String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("chunked")
        })
    }

    fn content_length(&self) -> Option<u64> {
        self.values("content-length")
            .next_back()
            .and_then(parse_length)
    }

    pub fn request_framing(&self) -> Framing {
        if self.chunked() {
            return Framing::Chunked;
        }
        match self.content_length() {
            None | Some(0) => Framing::Empty,
            Some(n) => Framing::Length(n),
        }
    }

    /// Frame a response relative to the request method that produced it.
    /// Replies to `HEAD`, and `1xx`, `204` and `304`, never carry a body
    /// whatever their headers say.
    pub fn response_framing(&self, method: &str) -> Framing {
        if method.eq_ignore_ascii_case("HEAD")
            || (100..200).contains(&self.code)
            || self.code == 204
            || self.code == 304
        {
            return Framing::Empty;
        }
        if self.chunked() {
            return Framing::Chunked;
        }
        match self.content_length() {
            Some(0) => Framing::Empty,
            Some(n) => Framing::Length(n),
            None => Framing::Eof,
        }
    }

    /// Whether two parties could disagree on where this message's body ends.
    /// Nothing more is read from a connection after such a message.
    pub fn ambiguous_length(&self) -> bool {
        let encodings: Vec<_> = self.values("transfer-encoding").collect();
        let lengths: Vec<_> = self.values("content-length").collect();
        if !encodings.is_empty() {
            return !lengths.is_empty()
                || encodings.len() > 1
                || !encodings[0].trim_ascii().eq_ignore_ascii_case(b"chunked");
        }
        lengths
            .iter()
            .any(|l| parse_length(l).is_none() || parse_length(l) != parse_length(lengths[0]))
    }

    /// Whether the sender of this head allows another message after it.
    pub fn persistent(&self) -> bool {
        self.http11
            && !self.has_token("connection", "close")
            && !self.has_token("proxy-connection", "close")
    }

    pub fn expects_continue(&self) -> bool {
        self.http11 && self.has_token("expect", "100-continue")
    }

    pub fn is_event_stream(&self) -> bool {
        const EVENT_STREAM: &[u8] = b"text/event-stream";
        self.values("content-type").any(|v| {
            v.trim_ascii_start()
                .get(..EVENT_STREAM.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(EVENT_STREAM))
        })
    }
}

fn owned(headers: &[httparse::Header<'_>]) -> Vec<(String, Vec<u8>)> {
    headers
        .iter()
        .map(|h| (h.name.to_string(), h.value.to_vec()))
        .collect()
}

/// Run a parse, growing the header table until everything fits.
fn with_headers<'b>(
    parse: impl Fn(&mut [httparse::Header<'b>]) -> Result<Option<Head>, httparse::Error>,
) -> Result<Head> {
    let mut count = 64;
    loop {
        match parse(&mut vec![httparse::EMPTY_HEADER; count]) {
            Ok(Some(head)) => return Ok(head),
            Ok(None) => bail!("incomplete message head"),
            Err(httparse::Error::TooManyHeaders) if count < MAX_HEADERS => count *= 4,
            Err(e) => return Err(e.into()),
        }
    }
}

fn parse_length(value: &[u8]) -> Option<u64> {
    let digits = value.trim_ascii();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    Empty,
    Length(u64),
    Chunked,
    /// Delimited by the end of the connection.
    Eof,
}

#[derive(Debug)]
pub(crate) enum Piece {
    /// Body content.
    Data(Bytes),
    /// Chunk sizes, separators and trailers.
    Framing(Bytes),
}

impl Piece {
    pub fn into_raw(self) -> Bytes {
        match self {
            Piece::Data(b) | Piece::Framing(b) => b,
        }
    }
}

#[derive(Debug)]
enum State {
    Length(u64),
    Eof,
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Done,
}

/// Incremental body parser. The pieces, concatenated, are the exact input.
#[derive(Debug)]
pub(crate) struct BodyDecoder(State);

impl BodyDecoder {
    pub fn new(framing: Framing) -> Self {
        Self(match framing {
            Framing::Empty | Framing::Length(0) => State::Done,
            Framing::Length(n) => State::Length(n),
            Framing::Chunked => State::ChunkSize,
            Framing::Eof => State::Eof,
        })
    }

    pub fn is_done(&self) -> bool {
        matches!(self.0, State::Done)
    }

    /// Take the next piece out of `buf`, or `None` if more input is needed or
    /// the body is complete.
    pub fn next(&mut self, buf: &mut BytesMut) -> Result<Option<Piece>> {
        if buf.is_empty() {
            return Ok(None);
        }
        match &mut self.0 {
            State::Done => Ok(None),
            State::Eof => Ok(Some(Piece::Data(buf.split().freeze()))),
            State::Length(left) => {
                let data = take(buf, left);
                if *left == 0 {
                    self.0 = State::Done;
                }
                Ok(Some(Piece::Data(data)))
            }
            State::ChunkData(left) => {
                let data = take(buf, left);
                if *left == 0 {
                    self.0 = State::ChunkEnd;
                }
                Ok(Some(Piece::Data(data)))
            }
            State::ChunkEnd => {
                if buf.len() < 2 {
                    return Ok(None);
                }
                if !buf.starts_with(b"\r\n") {
                    bail!("missing CRLF after chunk data");
                }
                self.0 = State::ChunkSize;
                Ok(Some(Piece::Framing(buf.split_to(2).freeze())))
            }
            State::ChunkSize => {
                let Some(line) = take_line(buf)? else {
                    return Ok(None);
                };
                self.0 = match chunk_size(&line)? {
                    0 => State::Trailers,
                    n => State::ChunkData(n),
                };
                Ok(Some(Piece::Framing(line)))
            }
            State::Trailers => {
                let Some(line) = take_line(buf)? else {
                    return Ok(None);
                };
                if &line[..] == b"\r\n" {
                    self.0 = State::Done;
                }
                Ok(Some(Piece::Framing(line)))
            }
        }
    }

    /// The peer closed its side: fine where that ends the body, otherwise the
    /// body was cut short.
    pub fn finish(&mut self) -> Result<()> {
        match self.0 {
            State::Done => Ok(()),
            State::Eof => {
                self.0 = State::Done;
                Ok(())
            }
            _ => Err(anyhow!("connection closed before the body was complete")),
        }
    }
}

fn take(buf: &mut BytesMut, left: &mut u64) -> Bytes {
    let n = (buf.len() as u64).min(*left);
    *left -= n;
    buf.split_to(n as usize).freeze()
}

fn take_line(buf: &mut BytesMut) -> Result<Option<Bytes>> {
    match buf.windows(2).position(|w| w == b"\r\n") {
        Some(p) => Ok(Some(buf.split_to(p + 2).freeze())),
        None if buf.len() > MAX_CHUNK_LINE => bail!("chunk header line too long"),
        None => Ok(None),
    }
}

fn chunk_size(line: &[u8]) -> Result<u64> {
    let line = line.trim_ascii_end();
    match artemis_core::body::parse_chunk_size(line) {
        Some(size) => Ok(size as u64),
        None => bail!(
            "bad chunk size {:?}",
            String::from_utf8_lossy(&line[..line.len().min(32)])
        ),
    }
}

/// The content of a complete chunked body, without chunk framing or trailers.
/// `None` unless `raw` is exactly one well-formed chunked body.
pub(crate) fn dechunk(raw: &[u8]) -> Option<Bytes> {
    let mut buf = BytesMut::from(raw);
    let mut decoder = BodyDecoder::new(Framing::Chunked);
    let mut out = BytesMut::with_capacity(raw.len());
    while let Some(piece) = decoder.next(&mut buf).ok()? {
        if let Piece::Data(data) = piece {
            out.extend_from_slice(&data);
        }
    }
    (decoder.is_done() && buf.is_empty()).then(|| out.freeze())
}

/// Copy a head without the headers in `names`.
pub(crate) fn without_headers(head: &[u8], names: &[&str]) -> BytesMut {
    let mut out = BytesMut::with_capacity(head.len());
    let mut dropping = false;
    for (i, line) in head.split_inclusive(|b| *b == b'\n').enumerate() {
        // A folded continuation line belongs to the header before it.
        let folded = matches!(line.first(), Some(b' ' | b'\t'));
        if i > 0 && !folded {
            let name = line.split(|b| *b == b':').next().unwrap_or_default();
            dropping = names
                .iter()
                .any(|n| name.trim_ascii().eq_ignore_ascii_case(n.as_bytes()));
        }
        if !dropping {
            out.extend_from_slice(line);
        }
    }
    out
}

/// Append a header line to a complete head.
pub(crate) fn push_header(head: &mut BytesMut, line: &str) {
    head.truncate(head.len() - 2);
    head.extend_from_slice(line.as_bytes());
    head.extend_from_slice(b"\r\n\r\n");
}

/// Replace chunked framing with a `Content-Length`. `None` if the body is not
/// well-formed chunked data.
pub(crate) fn unchunk_message(message: &[u8]) -> Option<Bytes> {
    let (head, body) = message.split_at(head_len(message)?);
    let data = dechunk(body)?;
    let mut out = without_headers(head, &["transfer-encoding", "content-length", "trailer"]);
    push_header(&mut out, &format!("Content-Length: {}", data.len()));
    out.extend_from_slice(&data);
    Some(out.freeze())
}

/// Length of the head at the start of `buf`, terminator included.
pub(crate) fn head_len(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Append one read to `buf`; returns 0 at end of stream. TLS peers that close
/// without a close_notify also count as ended: the caller knows from the
/// framing whether the message was complete.
pub(crate) async fn read_more<R: AsyncRead + Unpin>(
    src: &mut R,
    buf: &mut BytesMut,
) -> io::Result<usize> {
    buf.reserve(READ_SIZE);
    match src.read_buf(buf).await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
        other => other,
    }
}

/// Read one message head, leaving whatever follows it in `buf`. `None` when
/// the peer closed without sending anything.
pub(crate) async fn read_head<R: AsyncRead + Unpin>(
    src: &mut R,
    buf: &mut BytesMut,
) -> Result<Option<Bytes>> {
    let mut searched = 0;
    loop {
        // Blank lines before a message are ignored (RFC 9112 section 2.2).
        while searched == 0 && buf.starts_with(b"\r\n") {
            let _ = buf.split_to(2);
        }
        if let Some(n) = head_len(&buf[searched..]) {
            return Ok(Some(buf.split_to(searched + n).freeze()));
        }
        if buf.len() > MAX_HEAD {
            bail!("message head too large");
        }
        // The terminator may straddle two reads.
        searched = buf.len().saturating_sub(3);
        if read_more(src, buf).await? == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("connection closed inside a message head");
        }
    }
}

/// A stream with bytes already read from it, which are read again first.
pub(crate) struct Buffered<S> {
    pub io: S,
    pub buf: BytesMut,
}

impl<S> Buffered<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            buf: BytesMut::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Buffered<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.buf.is_empty() {
            return Pin::new(&mut self.io).poll_read(cx, out);
        }
        let n = self.buf.len().min(out.remaining());
        out.put_slice(&self.buf.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Buffered<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The start of a byte stream, kept up to a limit, with the full length.
#[derive(Debug, Default)]
pub(crate) struct Capture {
    pub kept: BytesMut,
    pub total: u64,
}

impl Capture {
    pub fn push(&mut self, data: &[u8], cap: usize) {
        self.total += data.len() as u64;
        let room = cap.saturating_sub(self.kept.len()).min(data.len());
        self.kept.extend_from_slice(&data[..room]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framing(head: &[u8], method: &str) -> Framing {
        Head::response(head).unwrap().response_framing(method)
    }

    #[test]
    fn bodyless_responses_ignore_content_length() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n";
        assert_eq!(framing(head, "HEAD"), Framing::Empty);
        assert_eq!(framing(head, "GET"), Framing::Length(9999));
        for code in ["100 Continue", "204 No Content", "304 Not Modified"] {
            let head = format!("HTTP/1.1 {code}\r\nContent-Length: 5\r\n\r\n");
            assert_eq!(framing(head.as_bytes(), "GET"), Framing::Empty, "{code}");
        }
        assert_eq!(framing(b"HTTP/1.1 200 OK\r\n\r\n", "GET"), Framing::Eof);
    }

    #[test]
    fn heads_with_hundreds_of_headers_parse() {
        let mut head = "GET / HTTP/1.1\r\n".to_string();
        for i in 0..500 {
            head.push_str(&format!("X-{i}: 1\r\n"));
        }
        head.push_str("\r\n");
        assert_eq!(Head::request(head.as_bytes()).unwrap().headers.len(), 500);
    }

    #[test]
    fn conflicting_lengths_are_ambiguous() {
        let check = |h: &str| {
            Head::request(format!("POST / HTTP/1.1\r\n{h}\r\n").as_bytes())
                .unwrap()
                .ambiguous_length()
        };
        assert!(!check(""));
        assert!(!check("Content-Length: 5\r\n"));
        assert!(!check("Transfer-Encoding: chunked\r\n"));
        assert!(check("Content-Length: 5\r\nContent-Length: 6\r\n"));
        assert!(check("Content-Length: +5\r\n"));
        assert!(check("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n"));
        assert!(check("Transfer-Encoding: xchunked\r\n"));
    }

    #[test]
    fn chunked_decodes_one_byte_at_a_time() {
        let wire = b"4;ext=1\r\nwiki\r\n5\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\nNEXT";
        let mut decoder = BodyDecoder::new(Framing::Chunked);
        let (mut buf, mut raw, mut data) = (BytesMut::new(), Vec::new(), Vec::new());
        for b in wire {
            buf.extend_from_slice(&[*b]);
            while let Some(piece) = decoder.next(&mut buf).unwrap() {
                if let Piece::Data(d) = &piece {
                    data.extend_from_slice(d);
                }
                raw.extend_from_slice(&piece.into_raw());
            }
        }
        assert!(decoder.is_done());
        assert_eq!(data, b"wikipedia");
        assert_eq!(raw, wire[..wire.len() - 4]);
        assert_eq!(&buf[..], b"NEXT");
    }

    #[test]
    fn hostile_chunk_sizes_are_errors_or_truncation() {
        for size in ["1ffffffffffffffff", "-1", "+5", "", "zz"] {
            let mut buf = BytesMut::from(format!("{size}\r\nhello").as_bytes());
            let mut decoder = BodyDecoder::new(Framing::Chunked);
            assert!(decoder.next(&mut buf).is_err(), "{size}");
        }
        let mut buf = BytesMut::from(&b"ffffffffffffffff\r\nhello"[..]);
        let mut decoder = BodyDecoder::new(Framing::Chunked);
        while decoder.next(&mut buf).unwrap().is_some() {}
        assert!(decoder.finish().is_err());
    }

    #[test]
    fn unchunking_reframes_with_a_content_length() {
        let head = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nHost: x\r\n\r\n";
        let out = unchunk_message(format!("{head}5\r\nhello\r\n0\r\n\r\n").as_bytes()).unwrap();
        assert_eq!(
            &out[..],
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
        );
        assert!(unchunk_message(format!("{head}5\r\nhel").as_bytes()).is_none());
    }
}
