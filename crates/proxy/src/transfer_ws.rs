//! WebSocket detection + per-frame intercept.
//!
//! tokio-tungstenite has no `permessage-deflate`, so the forwarder removes the
//! client's `Sec-WebSocket-Extensions` offer and frames arrive uncompressed.

use crate::interceptor::{Interceptor, WsDecision};
use anyhow::Result;
use artemis_core::{ExchangeId, FrameDirection, ProxyEvent};
use artemis_history::{WsDirection, WsFrameStore};
use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::broadcast;
use tokio_tungstenite::{tungstenite::protocol::Message, WebSocketStream};

/// Returns `true` if the parsed request head is a WebSocket upgrade. Checks
/// `Upgrade: websocket`, `Connection: upgrade` (or any value that contains
/// the token `upgrade`), and `Sec-WebSocket-Version: 13`. These are RFC 6455
/// minimums.
pub fn is_upgrade_request(head: &[u8]) -> bool {
    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    let mut has_version_13 = false;
    let head = match std::str::from_utf8(head) {
        Ok(s) => s,
        Err(_) => return false,
    };
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let n = name.trim().to_ascii_lowercase();
            let v = value.trim();
            match n.as_str() {
                "upgrade" => {
                    if v.eq_ignore_ascii_case("websocket") {
                        has_upgrade = true;
                    }
                }
                "connection" => {
                    if v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                    {
                        has_connection_upgrade = true;
                    }
                }
                "sec-websocket-version" if v == "13" => {
                    has_version_13 = true;
                }
                _ => {}
            }
        }
    }
    has_upgrade && has_connection_upgrade && has_version_13
}

/// Returns the negotiated `Sec-WebSocket-Protocol` from a handshake response,
/// if any.
pub fn parse_subprotocol(resp_head: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(resp_head).ok()?;
    for line in s.split("\r\n") {
        let l = line.trim();
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-protocol") {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Bidirectional copy between client and upstream after the WS upgrade. Any
/// bytes coalesced with the upgrade head are flushed before the copy starts so
/// the first frame isn't lost. Fallback when frame-level parsing isn't needed.
pub async fn pump_websocket<C, U>(
    mut client: C,
    mut upstream: U,
    client_leftover: BytesMut,
    upstream_leftover: BytesMut,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if !client_leftover.is_empty() {
        upstream.write_all(&client_leftover).await?;
    }
    if !upstream_leftover.is_empty() {
        client.write_all(&upstream_leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// Parses each WebSocket frame, persists it, and runs it through the
/// interceptor before relaying.
///
/// Both `client` and `upstream` must be at the *post-handshake* position (101
/// exchanged): `from_raw_socket` expects the transport to start at a frame
/// boundary, including any frames that were read together with the handshake.
#[allow(clippy::too_many_arguments)]
pub async fn pump_websocket_with_capture<C, U>(
    client: C,
    upstream: U,
    exchange_id: ExchangeId,
    frame_store: Option<Arc<WsFrameStore>>,
    interceptor: Arc<Interceptor>,
    events: broadcast::Sender<ProxyEvent>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut client_ws = WebSocketStream::from_raw_socket(
        client,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;
    let mut upstream_ws = WebSocketStream::from_raw_socket(
        upstream,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;

    let mut seq: u64 = 0;
    let mut close_code: Option<u16> = None;
    loop {
        tokio::select! {
            biased;
            client_msg = client_ws.next() => {
                match client_msg {
                    Some(Ok(msg)) => {
                        seq += 1;
                        let action = handle_frame(
                            &exchange_id, seq, FrameDirection::C2s, &msg,
                            frame_store.as_deref(), interceptor.as_ref(), &events,
                        ).await;
                        match action {
                            FrameAction::ForwardOriginal => {
                                if upstream_ws.send(msg).await.is_err() {
                                    break;
                                }
                            }
                            FrameAction::ForwardEdited(edited) => {
                                let new_msg = edited_message(&msg, edited);
                                if upstream_ws.send(new_msg).await.is_err() {
                                    break;
                                }
                            }
                            FrameAction::Drop => {}
                            FrameAction::Close(code) => {
                                close_code = code;
                                let _ = upstream_ws.send(msg).await;
                                finish_close(&mut client_ws, &mut upstream_ws).await;
                                break;
                            }
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
            upstream_msg = upstream_ws.next() => {
                match upstream_msg {
                    Some(Ok(msg)) => {
                        seq += 1;
                        let action = handle_frame(
                            &exchange_id, seq, FrameDirection::S2c, &msg,
                            frame_store.as_deref(), interceptor.as_ref(), &events,
                        ).await;
                        match action {
                            FrameAction::ForwardOriginal => {
                                if client_ws.send(msg).await.is_err() {
                                    break;
                                }
                            }
                            FrameAction::ForwardEdited(edited) => {
                                let new_msg = edited_message(&msg, edited);
                                if client_ws.send(new_msg).await.is_err() {
                                    break;
                                }
                            }
                            FrameAction::Drop => {}
                            FrameAction::Close(code) => {
                                close_code = code;
                                let _ = client_ws.send(msg).await;
                                finish_close(&mut client_ws, &mut upstream_ws).await;
                                break;
                            }
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
        }
    }

    let _ = events.send(ProxyEvent::WebSocketClose {
        id: exchange_id,
        code: close_code,
    });
    Ok(())
}

/// Upper bound on waiting for both peers to acknowledge a close frame.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Complete the close handshake on both legs. Reading a leg to its end flushes
/// the reply owed to the peer that closed, and collects the other peer's reply;
/// dropping the sockets earlier would surface as an abnormal closure (1006).
async fn finish_close<C, U>(client: &mut WebSocketStream<C>, upstream: &mut WebSocketStream<U>)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        tokio::join!(
            async { while let Some(Ok(_)) = client.next().await {} },
            async { while let Some(Ok(_)) = upstream.next().await {} },
        )
    })
    .await;
}

#[derive(Debug)]
enum FrameAction {
    ForwardOriginal,
    ForwardEdited(Bytes),
    Drop,
    Close(Option<u16>),
}

fn message_payload(msg: &Message) -> Bytes {
    match msg {
        Message::Text(s) => Bytes::copy_from_slice(s.as_bytes()),
        Message::Binary(b) => Bytes::copy_from_slice(b),
        Message::Ping(b) | Message::Pong(b) => Bytes::copy_from_slice(b),
        Message::Close(Some(cf)) => Bytes::copy_from_slice(cf.reason.as_bytes()),
        Message::Close(None) => Bytes::new(),
        Message::Frame(f) => Bytes::copy_from_slice(f.payload()),
    }
}

fn message_opcode(msg: &Message) -> u8 {
    match msg {
        Message::Text(_) => 1,
        Message::Binary(_) => 2,
        Message::Close(_) => 8,
        Message::Ping(_) => 9,
        Message::Pong(_) => 10,
        Message::Frame(_) => 0,
    }
}

fn edited_message(orig: &Message, edited: Bytes) -> Message {
    match orig {
        Message::Text(_) => match std::str::from_utf8(&edited) {
            Ok(s) => Message::Text(s.to_string()),
            Err(_) => Message::Binary(edited.to_vec()),
        },
        Message::Binary(_) => Message::Binary(edited.to_vec()),
        // For control frames the payload is constrained; just rebuild as-is.
        Message::Ping(_) => Message::Ping(edited.to_vec()),
        Message::Pong(_) => Message::Pong(edited.to_vec()),
        other => other.clone(),
    }
}

async fn handle_frame(
    exchange_id: &ExchangeId,
    seq: u64,
    direction: FrameDirection,
    msg: &Message,
    frame_store: Option<&WsFrameStore>,
    interceptor: &Interceptor,
    events: &broadcast::Sender<ProxyEvent>,
) -> FrameAction {
    let payload = message_payload(msg);
    let opcode = message_opcode(msg);
    let fin = !matches!(msg, Message::Frame(_));

    // 1. Persist (best-effort).
    if let Some(store) = frame_store {
        let ts = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000;
        let _ = store.insert_frame(
            &exchange_id.to_string(),
            seq as i64,
            ts as i64,
            match direction {
                FrameDirection::C2s => WsDirection::C2s,
                FrameDirection::S2c => WsDirection::S2c,
            },
            opcode,
            fin,
            &payload,
        );
    }

    // 2. Emit summary event on the proxy bus.
    let _ = events.send(ProxyEvent::WebSocketFrame {
        id: *exchange_id,
        direction,
        opcode,
        size: payload.len() as u64,
        seq,
    });

    // 3. Close frames terminate the conversation; capture code, then forward.
    if let Message::Close(Some(cf)) = msg {
        return FrameAction::Close(Some(u16::from(cf.code)));
    }
    if matches!(msg, Message::Close(None)) {
        return FrameAction::Close(None);
    }

    // 4. Stage with the interceptor (no-op if disabled).
    match interceptor
        .stage_ws_frame(*exchange_id, seq, direction, payload)
        .await
    {
        WsDecision::Forward(None) => FrameAction::ForwardOriginal,
        WsDecision::Forward(Some(edited)) => FrameAction::ForwardEdited(edited),
        WsDecision::Drop => FrameAction::Drop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_request_recognised() {
        let head = b"GET /chat HTTP/1.1\r\n\
                     Host: example.com\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                     Sec-WebSocket-Version: 13\r\n\
                     \r\n";
        assert!(is_upgrade_request(head));
    }

    #[test]
    fn plain_get_is_not_upgrade() {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        assert!(!is_upgrade_request(head));
    }

    #[test]
    fn missing_version_header_is_rejected() {
        let head = b"GET / HTTP/1.1\r\n\
                     Host: x\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     \r\n";
        assert!(!is_upgrade_request(head));
    }

    #[test]
    fn connection_with_keepalive_token_still_qualifies() {
        let head = b"GET / HTTP/1.1\r\n\
                     Host: x\r\n\
                     Upgrade: websocket\r\n\
                     Connection: keep-alive, Upgrade\r\n\
                     Sec-WebSocket-Version: 13\r\n\
                     \r\n";
        assert!(is_upgrade_request(head));
    }

    #[test]
    fn upgrade_value_must_be_websocket() {
        let head = b"GET / HTTP/1.1\r\n\
                     Host: x\r\n\
                     Upgrade: h2c\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Version: 13\r\n\
                     \r\n";
        assert!(!is_upgrade_request(head));
    }

    #[test]
    fn case_insensitive_header_names() {
        let head = b"GET / HTTP/1.1\r\n\
                     host: x\r\n\
                     UPGRADE: WEBSOCKET\r\n\
                     CONNECTION: UPGRADE\r\n\
                     Sec-WebSocket-Version: 13\r\n\
                     \r\n";
        assert!(is_upgrade_request(head));
    }

    #[test]
    fn parse_subprotocol_is_optional() {
        let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        assert!(parse_subprotocol(head).is_none());
        let head = b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Protocol: chat\r\n\r\n";
        assert_eq!(parse_subprotocol(head).as_deref(), Some("chat"));
    }
}
