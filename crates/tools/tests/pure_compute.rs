//! Dispatch tests for the pure-compute tools: decoder, comparer, scope.
//! These don't touch the network, so they're cheap and fast.

use artemis_capability_bus::{AutoAllowGateway, ToolError, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use base64::Engine as _;
use serde_json::json;

mod common;

async fn registry(h: &common::Harness) -> ToolRegistry<AppDeps> {
    let _ = h.deps;
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

#[tokio::test]
async fn decoder_transform_base64_round_trip() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let b64 = base64::engine::general_purpose::STANDARD;
    let input = b64.encode(b"artemis");

    // encode direction: base64-encode "artemis" → "YXJ0ZW1pcw=="
    let out = reg
        .dispatch(
            "decoder.transform",
            json!({
                "input_b64": b64.encode(b"artemis"),
                "op": "base64",
                "direction": "encode",
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("encode");
    assert_eq!(
        out["output_text"].as_str().unwrap(),
        "YXJ0ZW1pcw==",
        "base64-encoded form"
    );

    // decode direction on the same encoded string → back to "artemis".
    let encoded_as_input = b64.encode(b"YXJ0ZW1pcw==");
    let out = reg
        .dispatch(
            "decoder.transform",
            json!({
                "input_b64": encoded_as_input,
                "op": "base64",
                "direction": "decode",
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("decode");
    assert_eq!(out["output_text"].as_str().unwrap(), "artemis");

    let _ = input; // silence unused
}

#[tokio::test]
async fn comparer_diff_picks_up_changes() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let b64 = base64::engine::general_purpose::STANDARD;

    let out = reg
        .dispatch(
            "comparer.diff",
            json!({
                "left_b64": b64.encode(b"line one\nline two\n"),
                "right_b64": b64.encode(b"line one\nline TWO\n"),
                "granularity": "line",
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("diff");
    let similarity = out["similarity"].as_f64().unwrap();
    assert!(
        similarity > 0.0 && similarity < 1.0,
        "similarity in (0,1), got {similarity}"
    );
    let spans = out["spans"].as_array().unwrap();
    let kinds: Vec<&str> = spans.iter().map(|s| s["tag"].as_str().unwrap()).collect();
    assert!(
        kinds.iter().any(|t| *t != "equal"),
        "at least one non-equal span"
    );
}

#[tokio::test]
async fn scope_set_then_get_round_trips() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;

    let out = reg
        .dispatch(
            "scope.set",
            json!({
                "rules": [
                    { "include": true,  "host_suffix": "example.com" },
                    { "include": false, "host_suffix": "secret.example.com" },
                ],
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scope.set");
    assert_eq!(out["applied"].as_u64().unwrap(), 2);

    let out = reg
        .dispatch(
            "scope.get",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scope.get");
    let rules = out["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["host_suffix"], "example.com");
    assert_eq!(rules[1]["include"], false);

    // scope.set also updates the live ScopeGuard — a wildcard-free rule
    // means out-of-scope hosts are refused.
    assert!(!h.deps.scope.is_in_scope("http", "evil.com", 80, "/"));
    assert!(h
        .deps
        .scope
        .is_in_scope("http", "api.example.com", 443, "/"));
}

#[tokio::test]
async fn unknown_tool_is_not_found() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let err = reg
        .dispatch(
            "no.such",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("missing");
    assert!(matches!(err, ToolError::NotFound(_)));
}

#[tokio::test]
async fn invalid_args_are_rejected_before_the_handler_runs() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry(&h).await;
    let err = reg
        .dispatch(
            "decoder.transform",
            json!({ "input_b64": 42, "op": "base64", "direction": "encode" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("int for a string field");
    assert!(matches!(err, ToolError::InvalidArgs(_)));
}

#[tokio::test]
async fn scope_set_survives_a_restart() {
    let h = common::harness(common::only_host("old.example")).await;
    registry(&h)
        .await
        .dispatch(
            "scope.set",
            json!({ "rules": [
                { "include": true, "host_suffix": "example.com" },
                { "include": false, "host_suffix": "admin.example.com", "path_prefix": "/x" },
            ]}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("scope.set");

    let blobs = h.temp.path().join("blobs");
    let (_, _, pool) =
        artemis_history::IngestActor::open(h.temp.path().join("project.sqlite"), blobs.clone())
            .unwrap();
    let blobs = std::sync::Arc::new(artemis_history::BlobStore::open(blobs).unwrap());
    let saved = artemis_history::HistoryStore::new(pool, blobs)
        .load_scope_rules()
        .unwrap();
    assert_eq!(saved.len(), 2);
    assert_eq!(saved[0].host_suffix.as_deref(), Some("example.com"));
    assert!(!saved[1].include);
    assert_eq!(saved[1].host_suffix.as_deref(), Some("admin.example.com"));
    assert_eq!(saved[1].path_prefix.as_deref(), Some("/x"));
}

#[tokio::test]
async fn scope_set_changes_nothing_when_it_cannot_save() {
    let h = common::harness(common::only_host("old.example")).await;
    let before = h.deps.scope_rules.lock().clone();
    h.deps
        .pool
        .get()
        .unwrap()
        .execute_batch("DROP TABLE scope_rules")
        .unwrap();
    registry(&h)
        .await
        .dispatch(
            "scope.set",
            json!({ "rules": [{ "include": true, "host_suffix": "new.example" }] }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("rules could not be saved");
    assert_eq!(*h.deps.scope_rules.lock(), before);
    assert!(h.deps.scope.is_in_scope("http", "old.example", 80, "/"));
    assert!(!h.deps.scope.is_in_scope("http", "new.example", 80, "/"));
}
