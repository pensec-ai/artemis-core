//! Outbound WebSocket frame replay.
//!
//! Opens a fresh, scope-gated WebSocket connection to a captured target, writes
//! a sequence of edited frames, and persists both sent (C2S) and received (S2C)
//! frames into [`WsFrameStore`] under a new synthetic exchange id. Scope-gated
//! at connect: an out-of-scope target is refused before any socket is opened.

use anyhow::{bail, Result};
use artemis_history::{WsDirection, WsFrameStore};
use artemis_scope::ScopeGuard;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

/// WebSocket frame opcode we support replaying. (Control frames — ping/pong/
/// close — are managed by the transport, not replayed.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsOpcode {
    Text,
    Binary,
}

impl WsOpcode {
    /// The RFC 6455 opcode number, as persisted by [`WsFrameStore`].
    fn as_u8(self) -> u8 {
        match self {
            WsOpcode::Text => 1,
            WsOpcode::Binary => 2,
        }
    }
}

/// One frame to replay outbound.
#[derive(Debug, Clone)]
pub struct WsOutFrame {
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// A replay request: the captured target plus the frames to send, in order.
#[derive(Debug, Clone)]
pub struct WsReplay {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// The original Upgrade path (e.g. `/ws-echo`).
    pub path: String,
    pub frames: Vec<WsOutFrame>,
}

/// How long to keep draining server→client frames after the last sent frame
/// before concluding the exchange. A short idle window: once the socket goes
/// quiet for this long we assume the responses are in.
const DRAIN_IDLE: Duration = Duration::from_millis(750);

/// Replay `r.frames` on a fresh scope-gated connection to the captured target,
/// persisting sent + received frames into `store` under a new synthetic
/// exchange id, which is returned (poll frames from it via
/// [`WsFrameStore::list_frames`]).
///
/// Refuses an out-of-scope target at connect — before any socket is opened.
pub async fn ws_replay(
    scope: &ScopeGuard,
    store: &WsFrameStore,
    r: WsReplay,
    allow_private: bool,
) -> Result<String> {
    // Scope-gate BEFORE connecting: no socket is opened for an out-of-scope
    // target.
    if !scope.is_in_scope(&r.scheme, &r.host, r.port, &r.path) {
        bail!(
            "ws_replay: target {}://{}:{}{} is out of scope",
            r.scheme,
            r.host,
            r.port,
            r.path
        );
    }

    // Resolve, reject internal/metadata targets, and PIN the socket to the
    // validated IP — the same SSRF guard every other egress path uses
    // (SendEngine, agent providers). Without it ws_replay was the one egress
    // that an in-scope hostname could steer to an internal address via DNS
    // rebinding; pinning to the validated addr also closes the rebinding window.
    let addr = artemis_sendengine::ssrf::resolve_validated(&r.host, r.port, allow_private)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("ws_replay: {} did not resolve", r.host))?;
    let url = format!("{}://{}:{}{}", r.scheme, r.host, r.port, r.path);
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let (mut socket, _resp) = tokio_tungstenite::client_async_tls(&url, tcp).await?;

    let exchange_id = uuid::Uuid::now_v7().to_string();
    let mut seq: i64 = 0;

    // Write each edited frame, persisting it as a client→server frame.
    for frame in &r.frames {
        let payload = Bytes::from(frame.payload.clone());
        let msg = match frame.opcode {
            WsOpcode::Text => Message::text(String::from_utf8_lossy(&frame.payload).into_owned()),
            WsOpcode::Binary => Message::binary(frame.payload.clone()),
        };
        socket.send(msg).await?;
        store.insert_frame(
            &exchange_id,
            seq,
            now_micros(),
            WsDirection::C2s,
            frame.opcode.as_u8(),
            true,
            &payload,
        )?;
        seq += 1;
    }
    socket.flush().await?;

    // Drain server→client frames until the socket goes idle for DRAIN_IDLE
    // (or closes / errors). Each data frame is persisted as an S2C frame.
    // The loop ends on the first non-`Ok(Some(Ok(_)))`: a transport error, the
    // stream closing, or the idle window elapsing — all meaning we're done
    // collecting responses.
    while let Ok(Some(Ok(msg))) = tokio::time::timeout(DRAIN_IDLE, socket.next()).await {
        let opcode = match &msg {
            Message::Text(_) => WsOpcode::Text,
            Message::Binary(_) => WsOpcode::Binary,
            Message::Close(_) => break,
            // Control frames (ping/pong) carry no app payload worth
            // persisting; keep draining.
            _ => continue,
        };
        let data = msg.into_data();
        store.insert_frame(
            &exchange_id,
            seq,
            now_micros(),
            WsDirection::S2c,
            opcode.as_u8(),
            true,
            &Bytes::from(data),
        )?;
        seq += 1;
    }

    // Best-effort graceful close; the exchange is already persisted.
    let _ = socket.close(None).await;

    Ok(exchange_id)
}

/// Microsecond unix timestamp, matching the `ts` column the frame store uses.
fn now_micros() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}
