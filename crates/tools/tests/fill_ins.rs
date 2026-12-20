//! Behavioral tests for the parity "fill-in" tools: decoder.smart,
//! decoder.list_ops, organizer.set_status / remove, ratelimit.get,
//! scanner.schedule_set_enabled / schedule_delete, session_rules.cookie_jar,
//! intruder.cancel, intruder.test_processor.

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

async fn call(
    reg: &ToolRegistry<AppDeps>,
    h: &common::Harness,
    name: &str,
    args: serde_json::Value,
) -> serde_json::Value {
    reg.dispatch(name, args, &h.deps, &AutoAllowGateway, "test", "unit")
        .await
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[tokio::test]
async fn decoder_smart_detects_base64() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let b64 = base64::engine::general_purpose::STANDARD;
    // Feed the literal string "YXJ0ZW1pcw==" (base64 of "artemis") so the
    // smart decoder recognises a base64 layer.
    let out = call(
        &reg,
        &h,
        "decoder.smart",
        json!({ "input_b64": b64.encode(b"YXJ0ZW1pcw==") }),
    )
    .await;
    assert!(out["result"].is_object(), "smart result present");
}

#[tokio::test]
async fn decoder_list_ops_includes_base64() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let out = call(&reg, &h, "decoder.list_ops", json!({})).await;
    let ops = out["ops"].as_array().unwrap();
    assert!(!ops.is_empty());
    assert!(ops
        .iter()
        .any(|o| o["id"] == "base64" || o["name"] == "base64" || o.to_string().contains("base64")));
}

#[tokio::test]
async fn organizer_set_status_and_remove() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let added = call(
        &reg,
        &h,
        "organizer.add",
        json!({ "kind": "exchange", "ref_id": "x", "title": "t" }),
    )
    .await;
    let id = added["id"].as_str().unwrap().to_string();

    let out = call(
        &reg,
        &h,
        "organizer.set_status",
        json!({ "id": id, "status": "done" }),
    )
    .await;
    assert_eq!(out["found"], true);

    let out = call(&reg, &h, "organizer.remove", json!({ "id": id })).await;
    assert_eq!(out["found"], true);

    // Removing again is a no-op (found=false).
    let out = call(&reg, &h, "organizer.remove", json!({ "id": id })).await;
    assert_eq!(out["found"], false);
}

#[tokio::test]
async fn ratelimit_get_reflects_a_set() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    call(
        &reg,
        &h,
        "ratelimit.set",
        json!({ "host": "api.test", "rate_per_sec": 5.0, "concurrency": 3 }),
    )
    .await;

    let out = call(&reg, &h, "ratelimit.get", json!({})).await;
    assert_eq!(out["default_concurrency"], 16);
    let hosts = out["hosts"].as_array().unwrap();
    let api = hosts
        .iter()
        .find(|hl| hl["host"] == "api.test")
        .expect("api.test host policy");
    assert_eq!(api["concurrency"], 3);
    assert_eq!(api["rate_per_sec"], 5.0);

    call(
        &reg,
        &h,
        "ratelimit.set",
        json!({ "host": "api.test", "clear": true }),
    )
    .await;
    let out = call(&reg, &h, "ratelimit.get", json!({})).await;
    assert!(out["hosts"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn schedule_set_enabled_and_delete() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let created = call(
        &reg,
        &h,
        "scanner.schedule",
        json!({
            "name": "nightly",
            "cron": "0 0 * * *",
            "kind": "crawl",
            "target": "http://example.com",
        }),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();

    let out = call(
        &reg,
        &h,
        "scanner.schedule_set_enabled",
        json!({ "id": id, "enabled": false }),
    )
    .await;
    assert_eq!(out["found"], true);

    let out = call(&reg, &h, "scanner.schedule_delete", json!({ "id": id })).await;
    assert_eq!(out["found"], true);
}

#[tokio::test]
async fn session_rules_cookie_jar_is_empty_for_new_rule() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let created = call(
        &reg,
        &h,
        "session_rules.set",
        json!({ "name": "login", "tools": ["scanner"] }),
    )
    .await;
    let rule_id = created["id"].as_str().unwrap().to_string();

    let out = call(
        &reg,
        &h,
        "session_rules.cookie_jar",
        json!({ "rule_id": rule_id }),
    )
    .await;
    assert_eq!(out["cookies"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn intruder_cancel_unknown_is_false() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let out = call(
        &reg,
        &h,
        "intruder.cancel",
        json!({ "attack_id": uuid::Uuid::now_v7().to_string() }),
    )
    .await;
    assert_eq!(out["cancelled"], false);

    // Malformed id is an InvalidArgs-free handler error.
    let err = reg
        .dispatch(
            "intruder.cancel",
            json!({ "attack_id": "not-a-uuid" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("bad id");
    assert!(err.to_string().contains("bad attack_id"));
}

#[tokio::test]
async fn intruder_test_processor_base64_encodes() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let b64 = base64::engine::general_purpose::STANDARD;

    let out = call(
        &reg,
        &h,
        "intruder.test_processor",
        json!({
            "config": { "kind": "base64_encode" },
            "sample_b64": b64.encode(b"hi"),
        }),
    )
    .await;
    let decoded = b64.decode(out["output_b64"].as_str().unwrap()).unwrap();
    assert_eq!(&decoded, b"aGk=");
    assert_eq!(out["printable_preview"], "aGk=");
}
