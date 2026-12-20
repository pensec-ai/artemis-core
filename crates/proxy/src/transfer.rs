//! Byte-exact HTTP/1.1 forwarder.
//!
//! We forward the original wire bytes rather than round-trip through
//! `http::HeaderMap`: a security tool's output must be forensically honest, and
//! HeaderMap would normalise whitespace, lowercase names, reorder multi-value
//! headers and quietly "fix" malformed input — hiding the exact bug we want to
//! catch. Heads are parsed only to discover framing.
//!
//! Both directions of an exchange run at once, and bodies stream through as
//! they arrive. A message is held in memory only when it will be paused or a
//! body rule applies to it.

use crate::exchange::{
    origin_path, Exchange, Shared, Target, MAX_REQUEST_BUFFER, MAX_RESPONSE_BUFFER,
};
use crate::http1::{
    dechunk, head_len, read_head, read_more, unchunk_message, without_headers, BodyDecoder,
    Buffered, Framing, Head, MAX_HEAD,
};
use crate::interceptor::{InterceptDecision, InterceptRuleAction};
use crate::rewrite::{needs_body, rewrite_head, rewrite_message};
use crate::transfer_ws::{is_upgrade_request, parse_subprotocol, pump_websocket_with_capture};
use crate::upstream::{connect, BoxedIo};
use anyhow::{anyhow, bail, Result};
use artemis_core::ProxyEvent;
use bytes::{Bytes, BytesMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// How long an idle client connection is kept for another request.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// How long a response may still take after the client closed its sending
/// side. Browsers close when they cancel; some scripts half-close and wait.
const HALF_CLOSED_TIMEOUT: Duration = Duration::from_secs(60);

/// Stop reading ahead of the current request past this many bytes.
const MAX_READ_AHEAD: usize = 64 * 1024;

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

const REQUEST_DROPPED: &[u8] = b"HTTP/1.1 504 Intercept Dropped\r\n\
      Content-Length: 17\r\n\
      Connection: close\r\n\
      \r\n\
      dropped by user\r\n";

/// Read the next request on a client connection. `None` when the client closed
/// it or left it idle.
pub(crate) async fn next_request<S>(conn: &mut Buffered<S>) -> Result<Option<(Bytes, Head)>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let read = read_head(&mut conn.io, &mut conn.buf);
    let Ok(head) = tokio::time::timeout(IDLE_TIMEOUT, read).await else {
        return Ok(None);
    };
    let Some(head) = head? else {
        return Ok(None);
    };
    match Head::request(&head) {
        Ok(parsed) => Ok(Some((head, parsed))),
        Err(e) => {
            let reply =
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = conn.io.write_all(reply).await;
            close(conn).await;
            Err(e.context("malformed request"))
        }
    }
}

/// Serve the requests inside a CONNECT tunnel, all for the same server.
pub(crate) async fn serve_h1<S>(
    shared: &Shared,
    mut conn: Buffered<S>,
    target: &Target,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    while let Some((head, req)) = next_request(&mut conn).await? {
        let recorded = target.in_scope(&shared.scope, &req.target);
        if !proxy_request(shared, &mut conn, target, head, req, recorded).await? {
            break;
        }
    }
    Ok(())
}

/// Forward one request and its response. Returns whether the client connection
/// can carry another request; if not, it has been closed.
///
/// Every request gets its own upstream connection, opened after any pause so a
/// held request cannot outlive the server's idle timeout.
pub(crate) async fn proxy_request<S>(
    shared: &Shared,
    conn: &mut Buffered<S>,
    target: &Target,
    head: Bytes,
    req: Head,
    recorded: bool,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let path = origin_path(&req.target);
    let ex = Exchange::start(shared, target, &req.method, path, recorded, false);
    let interceptor = &shared.interceptor;
    let websocket = is_upgrade_request(&head);
    // WebSocket handshakes are neither paused nor rewritten.
    let editable = recorded && !websocket;
    let rules = interceptor.compiled_rewrites().load_full();
    let action = if editable {
        interceptor.request_action(&ex.method, &target.host, &ex.path)
    } else {
        InterceptRuleAction::Forward
    };

    if action == InterceptRuleAction::Drop {
        stage_request(&ex, head).await;
        ex.request_dropped();
        return reply_and_close(conn, REQUEST_DROPPED).await;
    }

    let mut decoder = BodyDecoder::new(req.request_framing());
    let mut wire = if recorded && websocket {
        // Frames are parsed and shown in the clear, so compression must not be
        // negotiated.
        without_headers(&head, &["sec-websocket-extensions"])
    } else {
        BytesMut::from(&head[..])
    };
    let mut answered_continue = false;
    if action == InterceptRuleAction::Intercept
        || (editable && needs_body(&rules.request_rules, &ex.rewrite_ctx(None)))
    {
        if req.expects_continue() && !decoder.is_done() && conn.buf.is_empty() {
            conn.io.write_all(CONTINUE).await?;
            conn.io.flush().await?;
            answered_continue = true;
        }
        let limit = MAX_REQUEST_BUFFER + head.len();
        let read = buffer_body(&mut conn.io, &mut conn.buf, &mut decoder, &mut wire, limit);
        if let Err(e) = read.await {
            return reply_and_close(conn, &ex.fail(&e.context("request body"))).await;
        }
    }
    let complete = decoder.is_done();
    let mut wire = wire.freeze();

    if action == InterceptRuleAction::Intercept {
        if complete {
            let decision = tokio::select! {
                biased;
                decision = stage_request(&ex, wire.clone()) => decision,
                _ = closed(&mut conn.io, &mut conn.buf) => return Ok(false),
            };
            match decision {
                InterceptDecision::Drop => {
                    ex.request_dropped();
                    return reply_and_close(conn, REQUEST_DROPPED).await;
                }
                InterceptDecision::Forward(Some(edited)) if !edited.is_empty() => wire = edited,
                InterceptDecision::Forward(_) => {}
            }
        } else {
            tracing::warn!(host = %target.host, path = %ex.path, "request too large to intercept");
        }
    }
    if editable {
        wire = rewrite_request(&ex, &rules, wire, complete);
    }

    let prepared = split_head_body(&wire).and_then(|(head, body)| {
        Ok(if target.tls {
            (head, body)
        } else {
            (rewrite_request_line_to_origin(&head)?, body)
        })
    });
    let (out_head, out_body) = match prepared {
        Ok(parts) => parts,
        Err(e) => return reply_and_close(conn, &ex.fail(&e)).await,
    };
    let sent_method = match Head::request(&out_head) {
        Ok(sent) => sent.method,
        Err(_) => req.method.clone(),
    };
    ex.request(&out_head);
    ex.request(&out_body);

    let mut upstream = match connect(target, &[b"http/1.1"]).await {
        Ok((upstream, _)) => Buffered::new(upstream),
        Err(e) => return reply_and_close(conn, &ex.fail(&e)).await,
    };

    let uploaded = AtomicBool::new(false);
    let relay = ResponseRelay {
        ex: &ex,
        req: &req,
        sent_method: &sent_method,
        websocket,
        answered_continue,
        paused: AtomicBool::new(false),
    };
    let mut client_open = true;
    let end = {
        let (mut client_read, mut client_write) = tokio::io::split(&mut conn.io);
        let (mut up_read, mut up_write) = tokio::io::split(&mut upstream.io);
        let client_buf = &mut conn.buf;
        let upload = async {
            let mut sending = async {
                up_write.write_all(&out_head).await?;
                up_write.write_all(&out_body).await?;
                up_write.flush().await
            }
            .await
            .is_ok();
            while !decoder.is_done() {
                let mut out = BytesMut::new();
                while let Some(piece) = decoder.next(client_buf)? {
                    out.extend_from_slice(&piece.into_raw());
                }
                // A server may answer and stop reading early. Keep draining the
                // client so it gets to read that answer.
                if sending && !out.is_empty() {
                    sending = async {
                        up_write.write_all(&out).await?;
                        up_write.flush().await
                    }
                    .await
                    .is_ok();
                    if sending {
                        ex.request(&out);
                    }
                }
                if !decoder.is_done() && read_more(&mut client_read, client_buf).await? == 0 {
                    return Ok(());
                }
            }
            uploaded.store(true, Ordering::Relaxed);
            closed(&mut client_read, client_buf).await;
            anyhow::Ok(())
        };
        let download = relay.run(&mut up_read, &mut upstream.buf, &mut client_write);
        tokio::pin!(upload, download);
        tokio::select! {
            biased;
            end = &mut download => end,
            result = &mut upload => match result {
                Err(e) if ex.is_responding() => End::CutShort(e),
                Err(e) => End::Failed(e.context("request body")),
                Ok(()) if !uploaded.load(Ordering::Relaxed)
                    || relay.paused.load(Ordering::Relaxed) => End::ClientGone,
                Ok(()) => {
                    client_open = false;
                    tokio::time::timeout(HALF_CLOSED_TIMEOUT, &mut download)
                        .await
                        .unwrap_or(End::ClientGone)
                }
            },
        }
    };

    match end {
        End::Delivered { reusable } => {
            ex.complete();
            if reusable
                && client_open
                && uploaded.load(Ordering::Relaxed)
                && req.persistent()
                && !req.ambiguous_length()
            {
                return Ok(true);
            }
            close(conn).await;
        }
        End::Failed(e) => return reply_and_close(conn, &ex.fail(&e)).await,
        // Closing without a TLS close_notify tells the client it was cut off.
        End::CutShort(e) => ex.cut_short(&e),
        End::ClientGone => {}
        End::Upgraded(resp_head) => return run_websocket(ex, conn, upstream, resp_head).await,
    }
    Ok(false)
}

async fn run_websocket<S>(
    ex: Exchange,
    conn: &mut Buffered<S>,
    mut upstream: Buffered<BoxedIo>,
    resp_head: Bytes,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if !ex.recorded {
        conn.io.write_all(&resp_head).await?;
        let _ = tokio::io::copy_bidirectional(conn, &mut upstream).await;
        return Ok(false);
    }
    ex.upgraded(&resp_head);
    ex.emit(ProxyEvent::WebSocketOpen {
        id: ex.id,
        subprotocol: parse_subprotocol(&resp_head),
    });
    conn.io.write_all(&resp_head).await?;
    conn.io.flush().await?;
    let _ = pump_websocket_with_capture(
        conn,
        upstream,
        ex.id,
        ex.shared.ws_frames.clone(),
        ex.shared.interceptor.clone(),
        ex.shared.events.clone(),
    )
    .await;
    ex.announce_complete();
    Ok(false)
}

/// How the response side of an exchange ended.
enum End {
    Delivered {
        /// The client can tell where the response ended.
        reusable: bool,
    },
    /// Nothing was sent to the client yet.
    Failed(anyhow::Error),
    /// The server broke off partway through its response.
    CutShort(anyhow::Error),
    ClientGone,
    Upgraded(Bytes),
}

struct ResponseRelay<'a> {
    ex: &'a Exchange,
    req: &'a Head,
    /// Method that went upstream, after edits: it decides response framing.
    sent_method: &'a str,
    websocket: bool,
    answered_continue: bool,
    paused: AtomicBool,
}

impl ResponseRelay<'_> {
    async fn run<R, W>(&self, up: &mut R, buf: &mut BytesMut, client: &mut W) -> End
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let first = self
            .ex
            .response_within(self.final_head(up, buf, client))
            .await;
        match first {
            Ok((head, parsed)) if self.websocket && parsed.code == 101 => {
                drop(parsed);
                End::Upgraded(head)
            }
            Ok((head, parsed)) => self
                .deliver(up, buf, client, head, parsed)
                .await
                // Only writes to the client fail here.
                .unwrap_or(End::ClientGone),
            Err(e) => End::Failed(e),
        }
    }

    /// Read up to the final response head, passing interim (1xx) ones on.
    async fn final_head<R, W>(
        &self,
        up: &mut R,
        buf: &mut BytesMut,
        client: &mut W,
    ) -> Result<(Bytes, Head)>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            let Some(head) = read_head(up, buf).await? else {
                bail!("server closed the connection without a response");
            };
            let parsed = Head::response(&head)?;
            let head = if self.ex.recorded {
                strip_alt_svc_h3(&head)
            } else {
                head
            };
            if !(100..200).contains(&parsed.code) || parsed.code == 101 {
                return Ok((head, parsed));
            }
            // HTTP/1.0 clients do not know interim responses.
            if self.req.http11 && !(parsed.code == 100 && self.answered_continue) {
                client.write_all(&head).await?;
                client.flush().await?;
            }
        }
    }

    async fn deliver<R, W>(
        &self,
        up: &mut R,
        buf: &mut BytesMut,
        client: &mut W,
        head: Bytes,
        parsed: Head,
    ) -> std::io::Result<End>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let ex = self.ex;
        let framing = parsed.response_framing(self.sent_method);
        let plan = ResponsePlan::new(ex, &parsed, framing);
        let mut decoder = BodyDecoder::new(framing);
        let mut message = BytesMut::from(&head[..]);
        let mut broken = None;
        if plan.buffer {
            let limit = MAX_RESPONSE_BUFFER + head.len();
            broken = buffer_body(up, buf, &mut decoder, &mut message, limit)
                .await
                .err();
        }
        let message = message.freeze();

        if decoder.is_done() || plan.action == InterceptRuleAction::Drop {
            self.paused.store(true, Ordering::Relaxed);
            let edited = plan.edit(ex, &message, framing == Framing::Empty).await;
            self.paused.store(false, Ordering::Relaxed);
            ex.response_started(parsed.code);
            // A dropped response may not have been read to its end.
            let Some(out) = edited.filter(|_| decoder.is_done()) else {
                ex.response(&message);
                return Ok(End::Delivered { reusable: false });
            };
            ex.response(&out);
            client.write_all(&out).await?;
            client.flush().await?;
            return Ok(End::Delivered {
                reusable: is_self_delimited(&out, &self.req.method),
            });
        }

        let out = plan.stream_head(ex, &message);
        let reusable = framing != Framing::Eof
            && Head::response(&out).is_ok_and(|sent| {
                sent.persistent() && sent.response_framing(&self.req.method) == framing
            });
        ex.response_started(parsed.code);
        ex.response(&out);
        client.write_all(&out).await?;
        client.flush().await?;
        if let Some(e) = broken {
            return Ok(End::CutShort(e));
        }
        loop {
            let mut out = BytesMut::new();
            let parsed = loop {
                match decoder.next(buf) {
                    Ok(Some(piece)) => out.extend_from_slice(&piece.into_raw()),
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(e),
                }
            };
            if !out.is_empty() {
                ex.response(&out);
                client.write_all(&out).await?;
                client.flush().await?;
            }
            if let Err(e) = parsed {
                return Ok(End::CutShort(e));
            }
            if decoder.is_done() {
                return Ok(End::Delivered { reusable });
            }
            let ended = match read_more(up, buf).await {
                Ok(0) => decoder.finish(),
                Ok(_) => Ok(()),
                Err(e) => Err(e.into()),
            };
            if let Err(e) = ended {
                return Ok(End::CutShort(e));
            }
        }
    }
}

/// What rules and interception require for one response.
pub(crate) struct ResponsePlan {
    rules: std::sync::Arc<crate::rewrite::CompiledRewriteSet>,
    status: u16,
    pub action: InterceptRuleAction,
    /// Hold the whole body before sending anything.
    pub buffer: bool,
}

impl ResponsePlan {
    pub fn new(ex: &Exchange, head: &Head, framing: Framing) -> Self {
        let interceptor = &ex.shared.interceptor;
        let rules = interceptor.compiled_rewrites().load_full();
        let status = head.code;
        let action = if ex.recorded {
            interceptor.response_action(ex.id, &ex.method, &ex.target.host, &ex.path, status)
        } else {
            InterceptRuleAction::Forward
        };
        let wanted = action != InterceptRuleAction::Forward
            || (ex.recorded && needs_body(&rules.response_rules, &ex.rewrite_ctx(Some(status))));
        // An event stream may never end.
        let endless = head.is_event_stream() && framing != Framing::Empty;
        let too_long = matches!(framing, Framing::Length(n) if n > MAX_RESPONSE_BUFFER as u64);
        Self {
            rules,
            status,
            action,
            buffer: wanted && !endless && !too_long,
        }
    }

    /// Apply rules to a complete response, then pause it if it is to be
    /// paused. `None` when it was dropped.
    pub async fn edit(&self, ex: &Exchange, message: &Bytes, bodyless: bool) -> Option<Bytes> {
        if !ex.recorded {
            return Some(message.clone());
        }
        let rules = &self.rules.response_rules;
        let ctx = ex.rewrite_ctx(Some(self.status));
        let mut out = if bodyless {
            rewrite_head(message, rules, &ctx)
        } else {
            rewrite_message(message, rules, &ctx, || plain_response(message))
        };
        if self.action == InterceptRuleAction::Forward {
            return Some(out);
        }
        if self.action == InterceptRuleAction::Intercept
            && out.len() > MAX_RESPONSE_BUFFER + MAX_HEAD
        {
            self.too_large(ex, out.len());
            return Some(out);
        }
        let decision = ex
            .shared
            .interceptor
            .stage_response(
                ex.id,
                ex.method.clone(),
                ex.target.host.clone(),
                ex.target.port,
                ex.path.clone(),
                ex.target.tls,
                self.status,
                out.clone(),
            )
            .await;
        match decision {
            InterceptDecision::Drop => return None,
            InterceptDecision::Forward(None) => {}
            InterceptDecision::Forward(Some(edited)) => {
                let mut buf = BytesMut::from(&edited[..]);
                // A HEAD or 304 reply keeps the length of the body it describes.
                if !bodyless || head_len(&buf).is_some_and(|n| n < buf.len()) {
                    crate::rewrite::recompute_content_length_if_needed(&mut buf);
                }
                out = buf.freeze();
            }
        }
        Some(out)
    }

    /// Apply the header rules to a response that is streamed.
    pub fn stream_head(&self, ex: &Exchange, message: &Bytes) -> Bytes {
        if !ex.recorded {
            return message.clone();
        }
        if self.action == InterceptRuleAction::Intercept {
            self.too_large(ex, message.len());
        }
        rewrite_head(
            message,
            &self.rules.response_rules,
            &ex.rewrite_ctx(Some(self.status)),
        )
    }

    fn too_large(&self, ex: &Exchange, size: usize) {
        ex.emit(ProxyEvent::ResponseTooLargeToIntercept {
            id: ex.id,
            size: size as u64,
        });
    }
}

/// Real responses are nearly always compressed, so rules match decoded text.
fn plain_response(message: &Bytes) -> Option<Bytes> {
    let (plain, _) = artemis_history::decode_http_blob(message);
    if Head::response(&plain).ok()?.chunked() {
        return unchunk_message(&plain);
    }
    Some(plain)
}

/// Apply the request rules. Body rules need the `complete` message.
pub(crate) fn rewrite_request(
    ex: &Exchange,
    rules: &crate::rewrite::CompiledRewriteSet,
    wire: Bytes,
    complete: bool,
) -> Bytes {
    let ctx = ex.rewrite_ctx(None);
    let rules = &rules.request_rules;
    if !complete {
        return rewrite_head(&wire, rules, &ctx);
    }
    rewrite_message(&wire, rules, &ctx, || {
        if Head::request(&wire).is_ok_and(|h| h.chunked()) {
            unchunk_message(&wire)
        } else {
            Some(wire.clone())
        }
    })
}

pub(crate) async fn stage_request(ex: &Exchange, wire: Bytes) -> InterceptDecision {
    ex.shared
        .interceptor
        .stage_request(
            ex.id,
            ex.method.clone(),
            ex.target.host.clone(),
            ex.target.port,
            ex.path.clone(),
            ex.target.tls,
            wire,
        )
        .await
}

/// Read a body onto the end of `out`, exactly as received, until it is complete
/// or `out` passes `limit`.
async fn buffer_body<R: AsyncRead + Unpin>(
    src: &mut R,
    buf: &mut BytesMut,
    decoder: &mut BodyDecoder,
    out: &mut BytesMut,
    limit: usize,
) -> Result<()> {
    loop {
        while let Some(piece) = decoder.next(buf)? {
            out.extend_from_slice(&piece.into_raw());
        }
        if decoder.is_done() || out.len() > limit {
            return Ok(());
        }
        if read_more(src, buf).await? == 0 {
            return decoder.finish();
        }
    }
}

/// Whether a client that sent `method` can tell where `message` ends and may
/// send another request after it.
fn is_self_delimited(message: &[u8], method: &str) -> bool {
    let (Some(n), Ok(head)) = (head_len(message), Head::response(message)) else {
        return false;
    };
    let body = &message[n..];
    head.persistent()
        && head.code != 101
        && match head.response_framing(method) {
            Framing::Empty => body.is_empty(),
            Framing::Length(len) => len == body.len() as u64,
            Framing::Chunked => dechunk(body).is_some(),
            Framing::Eof => false,
        }
}

/// Wait until the client closes its side, keeping anything it sends meanwhile.
async fn closed<R: AsyncRead + Unpin>(src: &mut R, buf: &mut BytesMut) {
    while buf.len() < MAX_READ_AHEAD {
        if !matches!(read_more(src, buf).await, Ok(n) if n > 0) {
            return;
        }
    }
    std::future::pending().await
}

async fn reply_and_close<S>(conn: &mut Buffered<S>, reply: &[u8]) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = conn.io.write_all(reply).await;
    close(conn).await;
    Ok(false)
}

/// Close a client connection. Closing with unread input resets it, which can
/// destroy a response still in flight, so discard what the client is sending.
async fn close<S>(conn: &mut Buffered<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if conn.io.shutdown().await.is_err() {
        return;
    }
    let drain = async {
        loop {
            conn.buf.clear();
            let read = read_more(&mut conn.io, &mut conn.buf);
            match tokio::time::timeout(Duration::from_secs(2), read).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => return,
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(30), drain).await;
}

/// Drop any `Alt-Svc` header line whose value mentions `h3` from the head
/// of an H/1-shaped response blob. Returns the (possibly modified) bytes —
/// if no Alt-Svc h3 line is present we share the input `Bytes` unchanged.
///
/// Why parse-and-rebuild only the head: the body may be binary (compressed,
/// chunked, anything) so we leave it byte-exact. Only the lines between
/// the status line and the blank-line head terminator are touched.
pub(crate) fn strip_alt_svc_h3(resp: &Bytes) -> Bytes {
    let head_end = match resp.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => p + 4,
        None => return resp.clone(),
    };
    let head = &resp[..head_end];
    // Cheap reject: if "alt-svc" doesn't appear in the head at all, nothing
    // to do. Case-insensitive compare via lowercase ASCII match.
    let has_alt_svc = head.windows(7).any(|w| w.eq_ignore_ascii_case(b"alt-svc"));
    if !has_alt_svc {
        return resp.clone();
    }

    let mut new_head = BytesMut::with_capacity(head.len());
    let mut pos = 0usize;
    let mut changed = false;
    while pos < head.len() {
        let line_end = match head[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => pos + p,
            None => break,
        };
        let line = &head[pos..line_end];
        // Empty line marks end of head.
        if line.is_empty() {
            new_head.extend_from_slice(b"\r\n");
            break;
        }
        // Look for `Alt-Svc:` at the start of the line, then check the value
        // for an h3 token. `value.windows(2) == "h3"` is enough: real
        // Alt-Svc syntax is `<protocol>=<host>; ma=<n>` and the only
        // protocol token starting with "h3" is HTTP/3 (`h3`, `h3-27`, ...).
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"alt-svc") {
                let value = &line[colon + 1..];
                if value.windows(2).any(|w| w.eq_ignore_ascii_case(b"h3")) {
                    changed = true;
                    pos = line_end + 2;
                    continue;
                }
            }
        }
        new_head.extend_from_slice(line);
        new_head.extend_from_slice(b"\r\n");
        pos = line_end + 2;
    }
    if !changed {
        return resp.clone();
    }
    let mut out = BytesMut::with_capacity(new_head.len() + (resp.len() - head_end));
    out.extend_from_slice(&new_head);
    out.extend_from_slice(&resp[head_end..]);
    out.freeze()
}

/// Split a full raw HTTP/1.1 request into `(head_incl_terminator, body)`.
///
/// HTTP/1.1 mandates CRLF, but text editors + HTML textareas happily strip
/// the `\r`s without telling the user. We accept either `\r\n\r\n` or the
/// LF-only `\n\n` form; on the latter we rewrite the whole head to CRLF so
/// upstream servers (which are strict) still see a well-framed request.
fn split_head_body(raw: &[u8]) -> Result<(Bytes, Bytes)> {
    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        let head_end = p + 4;
        return Ok((
            Bytes::copy_from_slice(&raw[..head_end]),
            Bytes::copy_from_slice(&raw[head_end..]),
        ));
    }
    if let Some(p) = raw.windows(2).position(|w| w == b"\n\n") {
        let head_end = p + 2;
        let body_start = head_end;
        // Normalise head: bare `\n` → `\r\n` (except where `\r\n` already).
        let head = normalise_to_crlf(&raw[..head_end]);
        return Ok((head, Bytes::copy_from_slice(&raw[body_start..])));
    }
    Err(anyhow!("edited request missing \\r\\n\\r\\n terminator"))
}

fn normalise_to_crlf(head: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(head.len() + 16);
    let mut prev: u8 = 0;
    for &b in head {
        if b == b'\n' && prev != b'\r' {
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(&[b]);
        }
        prev = b;
    }
    out.freeze()
}

/// Replace `<METHOD> http://host[:port]/path HTTP/1.1` with
/// `<METHOD> /path HTTP/1.1`, matching origin-form expected by upstream.
fn rewrite_request_line_to_origin(head: &[u8]) -> Result<Bytes> {
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| anyhow!("no request line CRLF"))?;
    let line =
        std::str::from_utf8(&head[..line_end]).map_err(|_| anyhow!("non-utf8 request line"))?;
    let mut parts = line.splitn(3, ' ');
    let method = parts.next().ok_or_else(|| anyhow!("no method"))?;
    let target = parts.next().ok_or_else(|| anyhow!("no target"))?;
    let proto = parts.next().ok_or_else(|| anyhow!("no proto"))?;

    let new_target = if let Ok(u) = url::Url::parse(target) {
        let mut p = u.path().to_string();
        if let Some(q) = u.query() {
            p.push('?');
            p.push_str(q);
        }
        p
    } else {
        target.to_string()
    };

    let mut out = BytesMut::with_capacity(head.len());
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(new_target.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(proto.as_bytes());
    out.extend_from_slice(&head[line_end..]);
    Ok(out.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_head_body_crlf() {
        let raw = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nbody";
        let (head, body) = split_head_body(raw).unwrap();
        assert_eq!(&head[..], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(&body[..], b"body");
    }

    #[test]
    fn split_head_body_lf_only_is_normalised() {
        // Browser textareas produce LF-only output.
        let raw = b"DELETE /api/items/1 HTTP/1.1\nHost: x\n\nbody";
        let (head, body) = split_head_body(raw).unwrap();
        // Normalised head must end with \r\n\r\n and have no bare \n left.
        assert!(
            head.ends_with(b"\r\n\r\n"),
            "head should end with CRLF: {:?}",
            head
        );
        assert!(
            !head
                .iter()
                .enumerate()
                .any(|(i, &b)| { b == b'\n' && (i == 0 || head[i - 1] != b'\r') }),
            "head still has bare LF: {:?}",
            head
        );
        assert_eq!(&body[..], b"body");
    }

    #[test]
    fn split_head_body_missing_terminator_is_error() {
        let raw = b"GET / HTTP/1.1\r\nHost: x\r\n";
        assert!(split_head_body(raw).is_err());
    }

    #[test]
    fn absolute_form_request_normalised_to_origin_form() {
        // Plain-HTTP through the proxy: browsers send absolute-form. Without
        // the normalise step the history row stored
        // `path = "http://localhost:4000/api/items"`, and the UI then
        // rendered `http://localhost:4000` + that path = duplicated host.
        let h = b"GET http://localhost:4000/api/items HTTP/1.1\r\nHost: localhost:4000\r\n\r\n";
        let path = origin_path(&Head::request(h).unwrap().target);
        assert_eq!(path, "/api/items");
    }

    #[test]
    fn absolute_form_with_query_preserved() {
        let h = b"GET http://x.test/foo?a=1&b=2 HTTP/1.1\r\nHost: x.test\r\n\r\n";
        let path = origin_path(&Head::request(h).unwrap().target);
        assert_eq!(path, "/foo?a=1&b=2");
    }

    #[test]
    fn origin_form_passes_through_unchanged() {
        let h = b"GET /already/origin?x=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        let path = origin_path(&Head::request(h).unwrap().target);
        assert_eq!(path, "/already/origin?x=1");
    }

    #[test]
    fn alt_svc_h3_stripped_on_h1_response_body_preserved() {
        let raw: &[u8] = b"HTTP/1.1 200 OK\r\n\
                           Content-Type: application/json\r\n\
                           Alt-Svc: h3=\":4443\"; ma=2592000\r\n\
                           Content-Length: 11\r\n\
                           \r\n\
                           {\"ok\":true}";
        let out = strip_alt_svc_h3(&Bytes::copy_from_slice(raw));
        let s = std::str::from_utf8(&out).unwrap();
        assert!(!s.to_ascii_lowercase().contains("alt-svc"), "got: {s}");
        // Body untouched, other headers untouched.
        assert!(s.contains("Content-Type: application/json"));
        assert!(s.contains("Content-Length: 11"));
        assert!(s.ends_with("{\"ok\":true}"));
    }

    #[test]
    fn alt_svc_without_h3_passes_through() {
        // Only h3 advertisements are stripped — h2 / quic-on-tcp hints stay.
        let raw: &[u8] = b"HTTP/1.1 200 OK\r\n\
                          Alt-Svc: h2=\":443\"\r\n\
                          Content-Length: 0\r\n\
                          \r\n";
        let out = strip_alt_svc_h3(&Bytes::copy_from_slice(raw));
        assert_eq!(&out[..], raw, "non-h3 Alt-Svc should be preserved");
    }

    #[test]
    fn alt_svc_strip_is_a_noop_when_header_absent() {
        let raw: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let out = strip_alt_svc_h3(&Bytes::copy_from_slice(raw));
        assert_eq!(&out[..], raw);
    }
}
