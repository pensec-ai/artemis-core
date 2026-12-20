//! The serde tag (`type`, snake_case) is the discriminator the TypeScript UI
//! switches on — keep variants in lockstep with the frontend.

use crate::id::ExchangeId;
use serde::{Deserialize, Serialize};

/// "request" or "response" — distinguishes the two kinds of intercept staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptDirection {
    Request,
    Response,
}

/// Direction for a captured WebSocket frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameDirection {
    /// Client to server.
    C2s,
    /// Server to client.
    S2c,
}

/// Summary event on the proxy event bus. Kept small (~200 bytes)
/// so `tokio::sync::mpsc::channel(10_000)` throttled at 30 Hz is cheap.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProxyEvent {
    ExchangeStart {
        id: ExchangeId,
        method: String,
        host: String,
        port: u16,
        path: String,
        tls: bool,
    },
    ExchangeComplete {
        id: ExchangeId,
        status: u16,
        latency_ms: u32,
        request_bytes: u64,
        response_bytes: u64,
    },
    ExchangeError {
        id: ExchangeId,
        message: String,
    },
    ProxyStarted {
        listen: String,
    },
    ProxyStopped,
    /// A request was paused by the interceptor and is waiting on a UI decision.
    RequestIntercepted {
        id: ExchangeId,
        method: String,
        host: String,
        port: u16,
        path: String,
        tls: bool,
        size: u64,
    },
    /// The interceptor released a previously paused request.
    RequestReleased {
        id: ExchangeId,
        /// "forward" | "drop"
        action: String,
    },
    /// A response was paused by the interceptor and is waiting on a UI decision.
    ResponseIntercepted {
        id: ExchangeId,
        status: u16,
        size: u64,
    },
    /// The interceptor released a previously paused response.
    ResponseReleased {
        id: ExchangeId,
        /// "forward" | "drop"
        action: String,
        edited: bool,
    },
    /// A response was too large to buffer for interception; it bypassed the
    /// queue and streamed straight through.
    ResponseTooLargeToIntercept {
        id: ExchangeId,
        size: u64,
    },
    /// The proxy started serving an HTTP/2 stream on an established connection.
    H2StreamStart {
        id: ExchangeId,
        stream_id: u32,
    },
    /// A WebSocket connection was opened end-to-end.
    WebSocketOpen {
        id: ExchangeId,
        subprotocol: Option<String>,
    },
    /// A WebSocket frame crossed the proxy.
    WebSocketFrame {
        id: ExchangeId,
        direction: FrameDirection,
        opcode: u8,
        size: u64,
        seq: u64,
    },
    /// A WebSocket connection closed.
    WebSocketClose {
        id: ExchangeId,
        code: Option<u16>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// `ProxyEvent` deliberately does not derive `PartialEq`, so a round-trip
    /// is asserted by re-serialising and comparing the JSON values. This also
    /// pins the on-the-wire shape the TypeScript side discriminates on.
    fn assert_round_trips(ev: &ProxyEvent, expected: Value) {
        let v = serde_json::to_value(ev).unwrap();
        assert_eq!(v, expected, "serialised shape must match the UI contract");
        let back: ProxyEvent = serde_json::from_value(v.clone()).unwrap();
        let reser = serde_json::to_value(&back).unwrap();
        assert_eq!(
            reser, v,
            "value must survive a deserialize -> serialize round-trip"
        );
    }

    #[test]
    fn exchange_start_is_internally_tagged_snake_case() {
        let id = ExchangeId::new();
        let ev = ProxyEvent::ExchangeStart {
            id,
            method: "GET".into(),
            host: "example.com".into(),
            port: 443,
            path: "/".into(),
            tls: true,
        };
        assert_round_trips(
            &ev,
            json!({
                "type": "exchange_start",
                "id": id.to_string(),
                "method": "GET",
                "host": "example.com",
                "port": 443,
                "path": "/",
                "tls": true,
            }),
        );
    }

    #[test]
    fn exchange_complete_round_trips() {
        let id = ExchangeId::new();
        let ev = ProxyEvent::ExchangeComplete {
            id,
            status: 200,
            latency_ms: 42,
            request_bytes: 120,
            response_bytes: 4096,
        };
        assert_round_trips(
            &ev,
            json!({
                "type": "exchange_complete",
                "id": id.to_string(),
                "status": 200,
                "latency_ms": 42,
                "request_bytes": 120,
                "response_bytes": 4096,
            }),
        );
    }

    #[test]
    fn unit_variant_serialises_to_just_the_tag() {
        assert_round_trips(
            &ProxyEvent::ProxyStopped,
            json!({ "type": "proxy_stopped" }),
        );
    }

    #[test]
    fn websocket_frame_direction_is_snake_case() {
        let id = ExchangeId::new();
        let ev = ProxyEvent::WebSocketFrame {
            id,
            direction: FrameDirection::S2c,
            opcode: 1,
            size: 9,
            seq: 3,
        };
        assert_round_trips(
            &ev,
            json!({
                "type": "web_socket_frame",
                "id": id.to_string(),
                "direction": "s2c",
                "opcode": 1,
                "size": 9,
                "seq": 3,
            }),
        );
    }

    #[test]
    fn optional_fields_round_trip_when_present_and_absent() {
        let id = ExchangeId::new();
        for code in [None, Some(1000u16)] {
            let ev = ProxyEvent::WebSocketClose { id, code };
            let back: ProxyEvent =
                serde_json::from_value(serde_json::to_value(&ev).unwrap()).unwrap();
            match back {
                ProxyEvent::WebSocketClose { code: got, .. } => assert_eq!(got, code),
                other => panic!("wrong variant decoded: {other:?}"),
            }
        }
    }

    #[test]
    fn frame_and_intercept_direction_enums_serialize_snake_case() {
        assert_eq!(
            serde_json::to_string(&FrameDirection::C2s).unwrap(),
            "\"c2s\""
        );
        assert_eq!(
            serde_json::to_string(&FrameDirection::S2c).unwrap(),
            "\"s2c\""
        );
        assert_eq!(
            serde_json::to_string(&InterceptDirection::Request).unwrap(),
            "\"request\""
        );
        assert_eq!(
            serde_json::to_string(&InterceptDirection::Response).unwrap(),
            "\"response\""
        );
    }
}
