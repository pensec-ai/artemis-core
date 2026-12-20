//! Behavioral tests for the `intercept.*` bus tools. The interception queue
//! is driven by staging a request/response/WS-frame on the SHARED interceptor
//! in a background task (exactly as the proxy hot path does), then resolving
//! it through the bus tool and asserting the staged future unblocks with the
//! expected decision.

use std::time::Duration;

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_core::{ExchangeId, FrameDirection};
use artemis_proxy::{InterceptDecision, WsDecision};
use artemis_tools::{register_all, AppDeps};
use base64::Engine as _;
use bytes::Bytes;
use serde_json::json;
use uuid::Uuid;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

async fn wait_until<F: Fn() -> bool>(f: F) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition never became true");
}

#[tokio::test]
async fn set_enabled_and_list_reflect_state() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let out = reg
        .dispatch(
            "intercept.set_enabled",
            json!({ "enabled": true }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["enabled"], true);
    assert_eq!(out["pending"], 0);

    let out = reg
        .dispatch(
            "intercept.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["enabled"], true);
    assert_eq!(out["items"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn forward_releases_a_staged_request_with_edits() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    h.deps.interceptor.set_enabled(true);

    let eid = ExchangeId(Uuid::now_v7());
    let interceptor = h.deps.interceptor.clone();
    let staged = tokio::spawn(async move {
        interceptor
            .stage_request(
                eid,
                "GET".into(),
                "example.com".into(),
                443,
                "/".into(),
                true,
                Bytes::from_static(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            )
            .await
    });

    wait_until(|| !h.deps.interceptor.list().is_empty()).await;

    // list sees it
    let out = reg
        .dispatch(
            "intercept.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let items = out["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], eid.to_string());
    assert_eq!(items[0]["direction"], "request");

    // get returns the raw bytes
    let out = reg
        .dispatch(
            "intercept.get",
            json!({ "id": eid.to_string() }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let raw = b64.decode(out["raw_b64"].as_str().unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("Host: example.com"));

    // forward with an edit
    let edited = b64.encode(b"GET /edited HTTP/1.1\nHost: example.com\n\n");
    let out = reg
        .dispatch(
            "intercept.forward",
            json!({ "id": eid.to_string(), "raw_b64": edited }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["forwarded"], true);
    assert_eq!(out["edited"], true);

    let decision = staged.await.unwrap();
    match decision {
        InterceptDecision::Forward(Some(bytes)) => {
            let s = String::from_utf8_lossy(&bytes);
            assert!(s.contains("/edited"));
            // CRLF re-injection happened
            assert!(s.contains("\r\n"));
        }
        other => panic!("expected Forward(Some), got {other:?}"),
    }
}

#[tokio::test]
async fn drop_rejects_a_staged_request() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    h.deps.interceptor.set_enabled(true);

    let eid = ExchangeId(Uuid::now_v7());
    let interceptor = h.deps.interceptor.clone();
    let staged = tokio::spawn(async move {
        interceptor
            .stage_request(
                eid,
                "GET".into(),
                "example.com".into(),
                443,
                "/".into(),
                true,
                Bytes::from_static(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            )
            .await
    });

    wait_until(|| !h.deps.interceptor.list().is_empty()).await;

    let out = reg
        .dispatch(
            "intercept.drop",
            json!({ "id": eid.to_string() }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["dropped"], true);

    assert!(matches!(staged.await.unwrap(), InterceptDecision::Drop));
}

#[tokio::test]
async fn get_on_missing_id_errors() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "intercept.get",
            json!({ "id": Uuid::now_v7().to_string() }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("no such pending item");
    assert!(err.to_string().contains("no such pending item"));
}

#[tokio::test]
async fn rules_set_then_get_round_trips_and_persists() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let out = reg
        .dispatch(
            "intercept.rules_set",
            json!({
                "default_action": "drop",
                "rules": [
                    { "action": "forward", "host_contains": "ads", "direction": "request" },
                ],
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["count"], 1);
    assert_eq!(out["default_action"], "drop");

    let out = reg
        .dispatch(
            "intercept.rules_get",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["default_action"], "drop");
    let rules = out["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["action"], "forward");
    assert_eq!(rules[0]["host_contains"], "ads");

    // Persisted to SQLite (survives a reload of the row table).
    let rows = h.deps.history.load_intercept_rules().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "forward");
}

#[tokio::test]
async fn ws_forward_and_pending_round_trip() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // enable WS intercept via the tool
    let out = reg
        .dispatch(
            "intercept.ws_set_enabled",
            json!({ "enabled": true }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["enabled"], true);

    let eid = ExchangeId(Uuid::now_v7());
    let interceptor = h.deps.interceptor.clone();
    let staged = tokio::spawn(async move {
        interceptor
            .stage_ws_frame(eid, 7, FrameDirection::C2s, Bytes::from_static(b"ping"))
            .await
    });

    wait_until(|| !h.deps.interceptor.ws_pending_list().is_empty()).await;

    let out = reg
        .dispatch(
            "intercept.ws_pending",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let frames = out["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["seq"], 7);
    assert_eq!(frames[0]["exchange_id"], eid.to_string());

    let b64 = base64::engine::general_purpose::STANDARD;
    let out = reg
        .dispatch(
            "intercept.ws_forward",
            json!({
                "exchange_id": eid.to_string(),
                "seq": 7,
                "payload_b64": b64.encode(b"pong"),
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["forwarded"], true);
    assert_eq!(out["edited"], true);

    match staged.await.unwrap() {
        WsDecision::Forward(Some(bytes)) => assert_eq!(&bytes[..], b"pong"),
        other => panic!("expected Forward(Some(pong)), got {other:?}"),
    }
}

#[tokio::test]
async fn ws_drop_rejects_a_staged_frame() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    h.deps.interceptor.set_ws_intercept_enabled(true);

    let eid = ExchangeId(Uuid::now_v7());
    let interceptor = h.deps.interceptor.clone();
    let staged = tokio::spawn(async move {
        interceptor
            .stage_ws_frame(eid, 1, FrameDirection::S2c, Bytes::from_static(b"x"))
            .await
    });

    wait_until(|| !h.deps.interceptor.ws_pending_list().is_empty()).await;

    let out = reg
        .dispatch(
            "intercept.ws_drop",
            json!({ "exchange_id": eid.to_string(), "seq": 1 }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["dropped"], true);

    assert!(matches!(staged.await.unwrap(), WsDecision::Drop));
}

#[tokio::test]
async fn edits_keep_binary_bodies_and_correct_the_length() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    h.deps.interceptor.set_enabled(true);
    let b64 = base64::engine::general_purpose::STANDARD;
    let raw: &[u8] = b"POST /a HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\x00\n\xfe";

    let edits = [
        (
            json!({ "head": "POST /b HTTP/1.1\nContent-Length: 4\n" }),
            &b"POST /b HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\x00\n\xfe"[..],
        ),
        (
            json!({ "raw_b64": b64.encode(b"POST /a HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff") }),
            &b"POST /a HTTP/1.1\r\nContent-Length: 1\r\n\r\n\xff"[..],
        ),
        (
            json!({
                "raw_b64": b64.encode(b"POST /a HTTP/1.1\r\nContent-Length: 9\r\n\r\n\xff"),
                "auto_content_length": false,
            }),
            &b"POST /a HTTP/1.1\r\nContent-Length: 9\r\n\r\n\xff"[..],
        ),
    ];
    for (mut args, expected) in edits {
        let eid = ExchangeId(Uuid::now_v7());
        let interceptor = h.deps.interceptor.clone();
        let staged = tokio::spawn(async move {
            interceptor
                .stage_request(
                    eid,
                    "POST".into(),
                    "example.com".into(),
                    443,
                    "/a".into(),
                    true,
                    Bytes::from_static(raw),
                )
                .await
        });
        wait_until(|| !h.deps.interceptor.list().is_empty()).await;

        let id = json!({ "id": eid.to_string() });
        let got = reg
            .dispatch(
                "intercept.get",
                id,
                &h.deps,
                &AutoAllowGateway,
                "test",
                "unit",
            )
            .await
            .unwrap();
        assert_eq!(b64.decode(got["raw_b64"].as_str().unwrap()).unwrap(), raw);
        assert_eq!(got["head"], "POST /a HTTP/1.1\r\nContent-Length: 4");

        args["id"] = json!(eid.to_string());
        reg.dispatch(
            "intercept.forward",
            args,
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
        match staged.await.unwrap() {
            InterceptDecision::Forward(Some(bytes)) => assert_eq!(&bytes[..], expected),
            other => panic!("expected Forward(Some), got {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_chunked_response_is_decoded_for_editing() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    h.deps.interceptor.set_enabled(true);
    h.deps
        .interceptor
        .set_rules(vec![artemis_proxy::InterceptRule {
            action: artemis_proxy::InterceptRuleAction::Intercept,
            method: None,
            host_contains: None,
            path_contains: None,
            direction: artemis_proxy::RuleDirection::Response,
            status_min: None,
            status_max: None,
        }]);
    let eid = ExchangeId(Uuid::now_v7());
    let interceptor = h.deps.interceptor.clone();
    let staged = tokio::spawn(async move {
        interceptor
            .stage_response(
                eid,
                "GET".into(),
                "example.com".into(),
                443,
                "/".into(),
                true,
                200,
                Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
                ),
            )
            .await
    });
    wait_until(|| !h.deps.interceptor.list().is_empty()).await;

    let args = json!({ "id": eid.to_string(), "head": "HTTP/1.1 201 Created" });
    reg.dispatch(
        "intercept.forward",
        args,
        &h.deps,
        &AutoAllowGateway,
        "test",
        "unit",
    )
    .await
    .unwrap();
    match staged.await.unwrap() {
        InterceptDecision::Forward(Some(bytes)) => assert_eq!(
            &bytes[..],
            b"HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\nabc"
        ),
        other => panic!("expected Forward(Some), got {other:?}"),
    }
}
