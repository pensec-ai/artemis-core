//! Behavioral tests for the proxy-parity gap-fillers: match-and-replace
//! rules (get/set/test), `proxy.ws_frames`, `proxy.clear_history`,
//! `sitemap.get`, and `repeater.from_exchange`.

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use base64::Engine as _;
use serde_json::json;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

#[tokio::test]
async fn rewrite_rules_set_get_and_test() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let rule = json!({
        "enabled": true,
        "direction": "request",
        "target": { "kind": "body" },
        "match_type": "literal",
        "match_text": "foo",
        "replace_text": "bar",
    });

    let out = reg
        .dispatch(
            "proxy.rewrite_rules_set",
            json!({ "rules": [rule.clone()] }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["count"], 1);
    // Shared interceptor sees the compiled rule.
    assert_eq!(h.deps.interceptor.rewrite_rules().len(), 1);

    let out = reg
        .dispatch(
            "proxy.rewrite_rules_get",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let rules = out["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["match_text"], "foo");

    // Dry-run the rule over a sample request (body target needs the head/body
    // boundary to locate the body).
    let b64 = base64::engine::general_purpose::STANDARD;
    let sample = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nfoo and foo";
    let out = reg
        .dispatch(
            "proxy.rewrite_test",
            json!({
                "rule": rule,
                "sample_b64": b64.encode(sample),
                "direction": "request",
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let after = b64.decode(out["after_b64"].as_str().unwrap()).unwrap();
    let after = String::from_utf8_lossy(&after);
    assert!(after.contains("bar and bar"), "body rewritten: {after}");
    assert_eq!(out["applications"], 2);
}

#[tokio::test]
async fn rewrite_rules_set_rejects_bad_regex() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "proxy.rewrite_rules_set",
            json!({ "rules": [{
                "target": { "kind": "body" },
                "match_type": "regex",
                "match_text": "(unclosed",
                "replace_text": "x",
            }] }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("invalid regex");
    assert!(err.to_string().contains("compile rewrite rules"));
}

#[tokio::test]
async fn ws_frames_lists_seeded_frames() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let exchange_id = common::seed_fake_exchange(&h, "ws.example.com", "/chat", 101).await;
    h.deps
        .ws_frames
        .insert_frame(
            &exchange_id,
            1,
            1000,
            artemis_history::WsDirection::C2s,
            1,
            true,
            &bytes::Bytes::from_static(b"hello"),
        )
        .unwrap();
    h.deps
        .ws_frames
        .insert_frame(
            &exchange_id,
            2,
            2000,
            artemis_history::WsDirection::S2c,
            1,
            true,
            &bytes::Bytes::from_static(b"world"),
        )
        .unwrap();

    let out = reg
        .dispatch(
            "proxy.ws_frames",
            json!({ "exchange_id": exchange_id }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let frames = out["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["seq"], 1);

    // offset cursor skips frame 1.
    let out = reg
        .dispatch(
            "proxy.ws_frames",
            json!({ "exchange_id": exchange_id, "offset": 1 }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let frames = out["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["seq"], 2);
}

#[tokio::test]
async fn clear_history_empties_the_store() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    common::seed_fake_exchange(&h, "a.example.com", "/one", 200).await;
    common::seed_fake_exchange(&h, "b.example.com", "/two", 200).await;

    let out = reg
        .dispatch(
            "proxy.clear_history",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["cleared"], 2);
    assert_eq!(h.deps.history.count().unwrap(), 0);
}

#[tokio::test]
async fn sitemap_get_aggregates_and_filters() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    common::seed_fake_exchange(&h, "a.example.com", "/one", 200).await;
    common::seed_fake_exchange(&h, "b.example.com", "/two", 200).await;

    let out = reg
        .dispatch(
            "sitemap.get",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["nodes"].as_array().unwrap().len(), 2);

    let out = reg
        .dispatch(
            "sitemap.get",
            json!({ "host_filter": "a.example" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let nodes = out["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["host"], "a.example.com");
}

#[tokio::test]
async fn repeater_from_exchange_returns_replayable_request() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let id = common::seed_fake_exchange(&h, "target.example.com", "/api", 200).await;

    let out = reg
        .dispatch(
            "repeater.from_exchange",
            json!({ "exchange_id": id }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    assert_eq!(out["host"], "target.example.com");
    assert_eq!(out["scheme"], "http");
    assert_eq!(out["port"], 80);
    let b64 = base64::engine::general_purpose::STANDARD;
    let raw = b64.decode(out["raw_b64"].as_str().unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("GET /api"));
}

#[tokio::test]
async fn repeater_from_exchange_errors_on_unknown_id() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "repeater.from_exchange",
            json!({ "exchange_id": uuid::Uuid::now_v7().to_string() }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("unknown exchange");
    assert!(err.to_string().contains("no exchange"));
}
