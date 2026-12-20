use std::convert::Infallible;
use std::net::SocketAddr;

use anyhow::Result;
use bytes::Bytes;
use data_encoding::BASE64;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use super::Shared;
use crate::payload::parse_cid_from_qname;
use crate::InteractionKind;

/// Max request bytes captured per callback.
const MAX_CAPTURE: usize = 256 * 1024;

/// Bind the HTTP callback recorder on `addr`. Returns the bound address and
/// a handle to the accept loop.
pub async fn serve_http_recorder(
    addr: SocketAddr,
    shared: Shared,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let handle = tokio::spawn(accept_loop(listener, shared, Role::Recorder));
    Ok((bound, handle))
}

/// Bind the bearer-protected poll API on `addr`. Returns the bound address
/// and a handle to the accept loop.
pub async fn serve_poll_api(
    addr: SocketAddr,
    shared: Shared,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let handle = tokio::spawn(accept_loop(listener, shared, Role::Poll));
    Ok((bound, handle))
}

#[derive(Clone, Copy)]
enum Role {
    Recorder,
    Poll,
}

async fn accept_loop(listener: TcpListener, shared: Shared, role: Role) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "http accept failed");
                break;
            }
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |req| {
                let shared = shared.clone();
                async move {
                    Ok::<_, Infallible>(match role {
                        Role::Recorder => record_request(req, &shared, peer).await,
                        Role::Poll => poll_response(req, &shared),
                    })
                }
            });
            if let Err(e) = http1::Builder::new().serve_connection(io, service).await {
                tracing::debug!(error = %e, "http connection error");
            }
        });
    }
}

/// Capture an inbound callback and reply `200 OK`.
async fn record_request(
    req: Request<Incoming>,
    shared: &Shared,
    peer: SocketAddr,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();

    // cid: first from the path's leading segment, else from the Host header.
    let path_seg = uri
        .path()
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    let cid = if !path_seg.is_empty() {
        path_seg.to_ascii_lowercase()
    } else {
        headers
            .get(hyper::header::HOST)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| parse_cid_from_qname(h.split(':').next().unwrap_or("")))
            .unwrap_or_default()
    };

    // Reconstruct a textual head + bounded body for the evidence blob.
    let mut raw = format!(
        "{} {} {:?}\r\n",
        method,
        uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"),
        req.version()
    );
    for (name, value) in &headers {
        raw.push_str(&format!(
            "{}: {}\r\n",
            name,
            value.to_str().unwrap_or("<binary>")
        ));
    }
    raw.push_str("\r\n");
    let mut raw = raw.into_bytes();
    if let Ok(collected) = req.into_body().collect().await {
        let body = collected.to_bytes();
        let take = body.len().min(MAX_CAPTURE.saturating_sub(raw.len()));
        raw.extend_from_slice(&body[..take]);
    }

    shared.record(
        cid,
        InteractionKind::Http,
        peer.ip().to_string(),
        None,
        Some(BASE64.encode(&raw)),
    );

    Response::new(Full::new(Bytes::from_static(b"ok")))
}

/// Serve recorded interactions since a cursor, gated on the bearer token.
fn poll_response(req: Request<Incoming>, shared: &Shared) -> Response<Full<Bytes>> {
    if req.uri().path() != "/poll" {
        return status(StatusCode::NOT_FOUND, "not found");
    }
    let authorised = req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|t| t == shared.token.as_str())
        .unwrap_or(false);
    if !authorised {
        return status(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let cursor = req
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("cursor=")))
        .map(|c| c.to_string())
        .unwrap_or_default();

    let batch = shared.recorder.since(&cursor);
    let body = serde_json::to_vec(&batch).unwrap_or_else(|_| b"[]".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("valid response")
}

fn status(code: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(code)
        .body(Full::new(Bytes::from_static(msg.as_bytes())))
        .expect("valid response")
}
