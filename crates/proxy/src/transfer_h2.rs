//! HTTP/2 server loop.
//!
//! Each stream gets its own upstream connection, speaking h2 or HTTP/1.1 as the
//! server prefers. Rules, interception and history see H/1-shaped messages.

use crate::exchange::{Exchange, Shared, Target, MAX_REQUEST_BUFFER, MAX_RESPONSE_BUFFER};
use crate::h2_bridge::{
    build_h2_request_from_bytes, build_h2_response_from_bytes, request_head, response_head,
};
use crate::http1::{
    head_len, push_header, read_head, read_more, unchunk_message, without_headers, BodyDecoder,
    Framing, Head, Piece, MAX_HEAD,
};
use crate::interceptor::{InterceptDecision, InterceptRuleAction};
use crate::rewrite::{needs_body, recompute_content_length_if_needed};
use crate::transfer::{rewrite_request, stage_request, strip_alt_svc_h3, ResponsePlan};
use crate::upstream::{connect, BoxedIo};
use anyhow::{anyhow, bail, Result};
use bytes::{Bytes, BytesMut};
use futures::stream::try_unfold;
use http::{HeaderMap, Request, Response};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type StreamedBody = UnsyncBoxBody<Bytes, BoxError>;

/// Drive an h2 connection the rustls server accepted with negotiated ALPN `h2`.
pub(crate) async fn serve_h2<S>(client: S, target: Target, shared: Shared) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: Request<Incoming>| {
        let (shared, target) = (shared.clone(), target.clone());
        async move { Ok::<_, Infallible>(handle(req, &target, &shared).await) }
    });
    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .max_header_list_size(MAX_HEAD as u32)
        .serve_connection(TokioIo::new(client), svc)
        .await
        .map_err(|e| anyhow!("h2 serve: {e}"))
}

async fn handle(
    req: Request<Incoming>,
    target: &Target,
    shared: &Shared,
) -> Response<StreamedBody> {
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let recorded = target.in_scope(&shared.scope, &path);
    let method = req.method().as_str();
    let ex = Arc::new(Exchange::start(
        shared, target, method, path, recorded, true,
    ));
    ex.emit(artemis_core::ProxyEvent::H2StreamStart {
        id: ex.id,
        stream_id: 1, // hyper hides the actual stream id
    });
    match forward(&ex, req).await {
        Ok(resp) => resp,
        Err(e) => {
            let reply = ex.fail(&e);
            let body = reply.slice(head_len(&reply).unwrap_or(0)..);
            text_response(502, body)
        }
    }
}

fn text_response(status: u16, body: Bytes) -> Response<StreamedBody> {
    let mut resp = Response::new(full(body));
    *resp.status_mut() = http::StatusCode::from_u16(status).unwrap_or_default();
    resp
}

fn full(body: Bytes) -> StreamedBody {
    Full::new(body).map_err(|e| match e {}).boxed_unsync()
}

async fn forward(ex: &Arc<Exchange>, req: Request<Incoming>) -> Result<Response<StreamedBody>> {
    let interceptor = &ex.shared.interceptor;
    let rules = interceptor.compiled_rewrites().load_full();
    let action = if ex.recorded {
        interceptor.request_action(&ex.method, &ex.target.host, &ex.path)
    } else {
        InterceptRuleAction::Forward
    };
    let (parts, mut body) = req.into_parts();
    let mut wire = request_head(&parts);
    if action == InterceptRuleAction::Drop {
        stage_request(ex, wire.freeze()).await;
        ex.request_dropped();
        return Ok(text_response(504, Bytes::from_static(b"dropped by user")));
    }

    let mut complete = body.is_end_stream();
    if action == InterceptRuleAction::Intercept
        || (ex.recorded && needs_body(&rules.request_rules, &ex.rewrite_ctx(None)))
    {
        let limit = MAX_REQUEST_BUFFER + wire.len();
        while !complete && wire.len() <= limit {
            match body.frame().await {
                Some(frame) => {
                    if let Ok(data) = frame.map_err(|e| anyhow!("request body: {e}"))?.into_data() {
                        wire.extend_from_slice(&data);
                    }
                }
                None => complete = true,
            }
        }
    }
    if complete {
        wire = with_length(wire, &ex.method);
    }
    let mut wire = wire.freeze();
    if ex.recorded {
        wire = rewrite_request(ex, &rules, wire, complete);
    }
    if action == InterceptRuleAction::Intercept {
        if complete {
            match stage_request(ex, wire.clone()).await {
                InterceptDecision::Drop => {
                    ex.request_dropped();
                    return Ok(text_response(504, Bytes::from_static(b"dropped by user")));
                }
                InterceptDecision::Forward(Some(edited)) if !edited.is_empty() => {
                    wire = with_length(BytesMut::from(&edited[..]), &ex.method).freeze();
                }
                InterceptDecision::Forward(_) => {}
            }
        } else {
            tracing::warn!(host = %ex.target.host, path = %ex.path, "request too large to intercept");
        }
    }
    let rest = (!complete).then_some(body);

    // Offer both protocols: h2-only servers refuse a client without `h2`.
    let connected = connect(&ex.target, &[b"h2", b"http/1.1"]).await;
    let (upstream, h2) = match connected {
        Ok(upstream) => upstream,
        Err(e) => {
            ex.request(&wire);
            return Err(e);
        }
    };
    let (method, head, source) = if h2 {
        send_h2(ex, upstream, wire, rest).await?
    } else {
        send_h1(ex, upstream, wire, rest).await?
    };
    respond(ex, &method, head, source).await
}

/// Give a complete request the framing HTTP/1 needs; h2 frames the body itself,
/// so its clients may leave the length out.
fn with_length(mut wire: BytesMut, method: &str) -> BytesMut {
    let Some(n) = head_len(&wire) else {
        return wire;
    };
    let framed = Head::request(&wire[..n]).is_ok_and(|h| {
        h.values("content-length").next().is_some()
            || h.values("transfer-encoding").next().is_some()
    });
    let expects_body = matches!(method, "POST" | "PUT" | "PATCH");
    if framed || (wire.len() == n && !expects_body) {
        return wire;
    }
    let body = wire.split_off(n);
    push_header(&mut wire, &format!("content-length: {}", body.len()));
    wire.extend_from_slice(&body);
    wire
}

/// Send over h2. Returns the method sent, the response head and its body.
async fn send_h2(
    ex: &Arc<Exchange>,
    upstream: BoxedIo,
    mut wire: Bytes,
    rest: Option<Incoming>,
) -> Result<(String, BytesMut, Source)> {
    if rest.is_none() {
        // h2 rejects a message whose length header disagrees with its body.
        if Head::request(&wire).is_ok_and(|h| h.chunked()) {
            wire = unchunk_message(&wire).unwrap_or(wire);
        }
        let mut fitted = BytesMut::from(&wire[..]);
        recompute_content_length_if_needed(&mut fitted);
        wire = fitted.freeze();
    }
    ex.request(&wire);
    let req = build_h2_request_from_bytes(&wire, "https", &ex.target.authority())?;
    let method = req.method().to_string();
    let req = req.map(|sent| match rest {
        None => full(sent),
        Some(rest) => {
            let ex = ex.clone();
            let first = futures::stream::iter([Ok(Frame::data(sent))]);
            let rest = try_unfold((ex, rest), |(ex, mut rest)| async move {
                let Some(frame) = rest.frame().await.transpose()? else {
                    return Ok::<_, BoxError>(None);
                };
                if let Some(data) = frame.data_ref() {
                    ex.request(data);
                }
                Ok(Some((frame, (ex, rest))))
            });
            StreamBody::new(futures::StreamExt::chain(first, rest)).boxed_unsync()
        }
    });

    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .max_header_list_size(MAX_HEAD as u32)
        .handshake(TokioIo::new(upstream))
        .await
        .map_err(|e| anyhow!("h2 client handshake: {e}"))?;
    tokio::spawn(conn);
    let response = async { Ok(sender.send_request(req).await?) };
    let resp = ex
        .response_within(response)
        .await
        .map_err(|e| e.context("h2 request"))?;
    let (parts, body) = resp.into_parts();
    Ok((method, response_head(&parts), Source::H2(body)))
}

/// Send over HTTP/1.1. Returns the method sent, the response head and its body.
async fn send_h1(
    ex: &Arc<Exchange>,
    upstream: BoxedIo,
    mut wire: Bytes,
    rest: Option<Incoming>,
) -> Result<(String, BytesMut, Source)> {
    let sent = Head::request(&wire)?;
    let mut chunked = false;
    let mut first = wire.clone();
    if rest.is_some() && sent.request_framing() == Framing::Empty {
        chunked = true;
        let n = head_len(&wire).unwrap_or(wire.len());
        let mut framed = without_headers(&wire[..n], &["content-length"]);
        push_header(&mut framed, "transfer-encoding: chunked");
        if wire.len() > n {
            framed.extend_from_slice(&chunk(&wire[n..]));
        }
        first = framed.freeze();
    }
    wire = first;
    ex.request(&wire);

    let (mut read, mut write) = tokio::io::split(upstream);
    let upload = AbortOnDrop(tokio::spawn({
        let ex = ex.clone();
        async move {
            write.write_all(&wire).await?;
            write.flush().await?;
            let Some(mut rest) = rest else {
                return Ok(());
            };
            while let Some(frame) = rest.frame().await.transpose()? {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                if data.is_empty() {
                    continue;
                }
                let data = if chunked { chunk(&data) } else { data };
                write.write_all(&data).await?;
                write.flush().await?;
                ex.request(&data);
            }
            if chunked {
                write.write_all(b"0\r\n\r\n").await?;
                write.flush().await?;
                ex.request(b"0\r\n\r\n");
            }
            Ok::<_, BoxError>(())
        }
    }));

    let mut buf = BytesMut::new();
    let response = async {
        loop {
            let Some(head) = read_head(&mut read, &mut buf).await? else {
                bail!("server closed the connection without a response");
            };
            let parsed = Head::response(&head)?;
            match parsed.code {
                101 => bail!("server switched protocols unasked"),
                100..=199 => continue,
                _ => return Ok((head, parsed)),
            }
        }
    };
    let (head, parsed) = ex.response_within(response).await?;
    let framing = parsed.response_framing(&sent.method);
    let head = if parsed.chunked() {
        without_headers(&head, &["transfer-encoding", "content-length", "trailer"])
    } else {
        BytesMut::from(&head[..])
    };
    let source = Source::H1 {
        read,
        buf,
        decoder: BodyDecoder::new(framing),
        _upload: upload,
    };
    Ok((sent.method, head, source))
}

fn chunk(data: &[u8]) -> Bytes {
    let mut out = BytesMut::from(format!("{:x}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out.freeze()
}

struct AbortOnDrop(tokio::task::JoinHandle<Result<(), BoxError>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A response body being read from the server. HTTP/1 chunk framing and
/// trailers are removed.
enum Source {
    H2(Incoming),
    H1 {
        read: ReadHalf<BoxedIo>,
        buf: BytesMut,
        decoder: BodyDecoder,
        _upload: AbortOnDrop,
    },
}

impl Source {
    fn is_done(&self) -> bool {
        match self {
            Source::H2(body) => body.is_end_stream(),
            Source::H1 { decoder, .. } => decoder.is_done(),
        }
    }

    async fn next(&mut self) -> Result<Option<Frame<Bytes>>> {
        match self {
            Source::H2(body) => Ok(body.frame().await.transpose()?),
            Source::H1 {
                read, buf, decoder, ..
            } => loop {
                match decoder.next(buf)? {
                    Some(Piece::Data(data)) => return Ok(Some(Frame::data(data))),
                    Some(Piece::Framing(_)) => continue,
                    None if decoder.is_done() => return Ok(None),
                    None => {}
                }
                if read_more(read, buf).await? == 0 {
                    decoder.finish()?;
                }
            },
        }
    }
}

async fn respond(
    ex: &Arc<Exchange>,
    sent_method: &str,
    head: BytesMut,
    mut source: Source,
) -> Result<Response<StreamedBody>> {
    let mut head = head.freeze();
    if ex.recorded {
        head = strip_alt_svc_h3(&head);
    }
    let parsed = Head::response(&head)?;
    let mut complete = source.is_done();
    let framing = match parsed.response_framing(sent_method) {
        Framing::Eof if complete => Framing::Empty,
        framing => framing,
    };
    let plan = ResponsePlan::new(ex, &parsed, framing);

    let mut message = BytesMut::from(&head[..]);
    let mut trailers: Option<HeaderMap> = None;
    let mut broken = None;
    if plan.buffer {
        let limit = MAX_RESPONSE_BUFFER + head.len();
        while !complete && message.len() <= limit && broken.is_none() {
            match source.next().await {
                Ok(Some(frame)) => match frame.into_data() {
                    Ok(data) => message.extend_from_slice(&data),
                    Err(frame) => trailers = frame.into_trailers().ok(),
                },
                Ok(None) => complete = true,
                Err(e) => broken = Some(e),
            }
        }
    }
    let message = message.freeze();

    let out = if complete || plan.action == InterceptRuleAction::Drop {
        let bodyless = message.len() == head.len();
        let edited = plan.edit(ex, &message, bodyless).await;
        // A dropped response may not have been read to its end.
        let Some(out) = edited.filter(|_| complete) else {
            ex.response_started(parsed.code);
            ex.response(&message);
            ex.complete();
            return Ok(text_response(502, Bytes::from_static(b"dropped by user")));
        };
        out
    } else {
        plan.stream_head(ex, &message)
    };
    let (parts, first) = build_h2_response_from_bytes(&out)?.into_parts();
    ex.response_started(parsed.code);
    ex.response(&out);
    if complete && trailers.is_none() {
        ex.complete();
        return Ok(Response::from_parts(parts, full(first)));
    }

    let state = Streaming {
        ex: ex.clone(),
        first: (!first.is_empty()).then_some(first),
        broken,
        source: (!complete).then_some(source),
        trailers,
    };
    let body = try_unfold(state, |mut state| async move {
        let frame = state.next().await?;
        Ok::<_, BoxError>(frame.map(|frame| (frame, state)))
    });
    Ok(Response::from_parts(
        parts,
        StreamBody::new(body).boxed_unsync(),
    ))
}

/// A response on its way to the client.
struct Streaming {
    ex: Arc<Exchange>,
    /// Body bytes read before streaming began.
    first: Option<Bytes>,
    broken: Option<anyhow::Error>,
    source: Option<Source>,
    trailers: Option<HeaderMap>,
}

impl Streaming {
    async fn next(&mut self) -> Result<Option<Frame<Bytes>>> {
        if let Some(first) = self.first.take() {
            return Ok(Some(Frame::data(first)));
        }
        let next = match (self.broken.take(), &mut self.source) {
            (Some(e), _) => Err(e),
            (None, Some(source)) => source.next().await,
            (None, None) => Ok(None),
        };
        match next {
            Ok(Some(frame)) => {
                if let Some(data) = frame.data_ref() {
                    self.ex.response(data);
                }
                Ok(Some(frame))
            }
            Ok(None) => {
                let trailers = self.trailers.take().map(Frame::trailers);
                if trailers.is_none() {
                    self.ex.complete();
                }
                Ok(trailers)
            }
            Err(e) => {
                self.ex.cut_short(&e);
                Err(e)
            }
        }
    }
}
