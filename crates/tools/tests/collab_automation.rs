//! Behavioral tests for the OAST (`collaborator.*`), automation
//! (`macros.*`, `session_rules.*`) and plugin (`plugins.*`) bus tools that
//! previously had only registration coverage.
//!
//! The harness wires the collaborator in **LocalOnly** mode, so the OAST tools
//! are fully exercisable without a live callback domain. Macros are recorded
//! from seeded exchanges and replayed against a loopback server. The plugin
//! host is uninitialized in a headless harness, which is itself the documented
//! behavior we assert.

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

/// A loopback server that answers every request `200 OK` with a cookie, so a
/// macro replay has something to drive and a jar to populate.
async fn spawn_ok_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = "ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

// ===========================================================================
// collaborator.*  (LocalOnly mode)
// ===========================================================================

#[tokio::test]
async fn collaborator_status_reports_local_mode() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let out = reg
        .dispatch(
            "collaborator.status",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("collaborator.status");
    assert_eq!(out["mode"], "local", "harness defaults to LocalOnly OAST");
    assert!(!out["health"].as_str().unwrap().is_empty());
    assert_eq!(out["payloads_issued"], 0, "nothing minted yet");
    assert_eq!(out["interactions_seen"], 0);
}

#[tokio::test]
async fn collaborator_generate_payload_mints_and_counts() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let out = reg
        .dispatch(
            "collaborator.generate_payload",
            json!({ "rule_id": "ssrf", "host_target": "app.example", "path": "/fetch" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("collaborator.generate_payload");
    let cid = out["cid"].as_str().expect("cid");
    assert!(!cid.is_empty(), "a correlation id is minted");
    assert!(
        !out["host"].as_str().unwrap().is_empty(),
        "callback host present"
    );
    assert!(
        out["http_url"].as_str().unwrap().starts_with("http"),
        "http payload URL present: {out}"
    );
    assert!(
        !out["smtp_addr"].as_str().unwrap().is_empty(),
        "smtp addr present"
    );

    // The mint is persisted, so status now counts one issued payload.
    let status = reg
        .dispatch(
            "collaborator.status",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("collaborator.status after mint");
    assert_eq!(status["payloads_issued"], 1);
}

#[tokio::test]
async fn collaborator_poll_returns_an_interactions_list() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    // No callbacks have arrived against the loopback fallback, so the poll is
    // a well-formed empty batch rather than an error.
    let out = reg
        .dispatch(
            "collaborator.poll",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("collaborator.poll");
    assert!(out["interactions"].is_array());
    assert_eq!(out["interactions"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn collaborator_configure_local_is_idempotent() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let out = reg
        .dispatch(
            "collaborator.configure",
            json!({ "mode": "local" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("collaborator.configure local");
    assert_eq!(out["mode"], "local");
    assert!(!out["health"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn collaborator_configure_rejects_unknown_and_incomplete_modes() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let err = reg
        .dispatch(
            "collaborator.configure",
            json!({ "mode": "telepathic" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("unknown mode");
    assert!(err.to_string().contains("invalid mode"), "{err}");

    // hosted mode requires base_url.
    let err = reg
        .dispatch(
            "collaborator.configure",
            json!({ "mode": "hosted" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("hosted without base_url");
    assert!(err.to_string().contains("base_url"), "{err}");
}

// ===========================================================================
// macros.*  + session_rules.*
// ===========================================================================

#[tokio::test]
async fn macros_record_list_replay_round_trip() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let port = spawn_ok_server().await;

    // Seed two exchanges that point at the live loopback server, then record
    // them into an ordered macro.
    let e1 = common::seed_exchange_at(&h, "GET", "http", "127.0.0.1", port, "/login").await;
    let e2 = common::seed_exchange_at(&h, "GET", "http", "127.0.0.1", port, "/dashboard").await;

    let rec = reg
        .dispatch(
            "macros.record",
            json!({ "name": "login-flow", "exchange_ids": [e1, e2] }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("macros.record");
    let macro_id = rec["id"].as_str().expect("macro id").to_string();
    assert_eq!(rec["steps"], 2, "two steps recorded in order");

    // It shows up in the list with its step count.
    let listed = reg
        .dispatch(
            "macros.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("macros.list");
    let macros = listed["macros"].as_array().unwrap();
    assert_eq!(macros.len(), 1);
    assert_eq!(macros[0]["id"], serde_json::json!(macro_id));
    assert_eq!(macros[0]["name"], "login-flow");
    assert_eq!(macros[0]["step_count"], 2);

    // Replaying it drives real traffic through the scope-gated send engine;
    // the server sets a cookie, so the replay result reports a populated jar.
    let replay = reg
        .dispatch(
            "macros.replay",
            json!({ "macro_id": macro_id }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("macros.replay");
    assert!(replay["cookies"].is_u64(), "cookie count present");
    assert!(replay["vars"].is_u64(), "extracted-var count present");
    assert!(
        replay["cookies"].as_u64().unwrap() >= 1,
        "the Set-Cookie from the server landed in the jar: {replay}"
    );
}

#[tokio::test]
async fn macros_record_errors_on_unknown_exchange() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "macros.record",
            json!({ "name": "x", "exchange_ids": [uuid::Uuid::now_v7().to_string()] }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("unknown exchange");
    assert!(err.to_string().contains("no exchange"), "{err}");
}

#[tokio::test]
async fn macros_replay_errors_on_unknown_macro() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "macros.replay",
            json!({ "macro_id": uuid::Uuid::now_v7().to_string() }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("unknown macro");
    assert!(err.to_string().contains("no macro"), "{err}");
}

#[tokio::test]
async fn session_rules_set_then_list_round_trips() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    // Empty to start.
    let out = reg
        .dispatch(
            "session_rules.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("session_rules.list empty");
    assert!(out["rules"].as_array().unwrap().is_empty());

    let created = reg
        .dispatch(
            "session_rules.set",
            json!({
                "name": "app-auth",
                "host_suffix": "app.example",
                "path_prefix": "/api",
                "tools": ["scanner", "repeater"]
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("session_rules.set");
    let rule_id = created["id"].as_str().expect("rule id").to_string();
    assert!(!rule_id.is_empty());

    let out = reg
        .dispatch(
            "session_rules.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("session_rules.list");
    let rules = out["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["id"], serde_json::json!(rule_id));
    assert_eq!(rules[0]["name"], "app-auth");
    assert_eq!(rules[0]["enabled"], true, "defaults to enabled");
    assert_eq!(rules[0]["host_suffix"], "app.example");
    assert_eq!(rules[0]["path_prefix"], "/api");
    let tools = rules[0]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2, "both bound tools persisted: {tools:?}");
    assert!(tools.iter().any(|t| t == "scanner"));
    assert!(tools.iter().any(|t| t == "repeater"));
}

// ===========================================================================
// plugins.*  (uninitialized host in a headless harness)
// ===========================================================================

#[tokio::test]
async fn plugins_list_is_empty_without_a_host() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    // plugins.list is documented to stay cheap + infallible: an uninitialized
    // host lists nothing rather than erroring.
    let out = reg
        .dispatch(
            "plugins.list",
            json!({}),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("plugins.list");
    assert!(out["plugins"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn plugins_load_and_unload_error_without_a_host() {
    // The harness builds no PluginHost, so load/unload surface the explicit
    // "plugin host is not initialized" error. This is the richest stable
    // behavior available without spinning up a full host + manifest on disk.
    let h = common::harness(common::allow_all()).await;
    let reg = registry();

    let err = reg
        .dispatch(
            "plugins.load",
            json!({ "path": "/nonexistent/plugin" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("no plugin host");
    assert!(
        err.to_string().contains("plugin host is not initialized"),
        "{err}"
    );

    let err = reg
        .dispatch(
            "plugins.unload",
            json!({ "id": "whatever" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("no plugin host");
    assert!(
        err.to_string().contains("plugin host is not initialized"),
        "{err}"
    );
}
