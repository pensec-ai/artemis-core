//! Behavioral tests for `sequencer.analyze` and
//! `sequencer.collect_from_intruder`.
//!
//! `analyze` is pure compute. `collect_from_intruder` runs a real (tiny)
//! Intruder attack against an in-process HTTP/1.1 server whose responses carry
//! a `token=…` value, grep-extracts it, then collects the column.

use std::time::Duration;

use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_tools::{register_all, AppDeps};
use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;

fn registry() -> ToolRegistry<AppDeps> {
    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    reg
}

/// Bind a loopback server that answers every request with a fixed body
/// carrying `token=ABC12`. Returns the bound port.
async fn spawn_token_server() -> u16 {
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
                let body = "token=ABC12";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

#[tokio::test]
async fn analyze_returns_a_session() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let b64 = base64::engine::general_purpose::STANDARD;

    // 40 four-byte tokens = 1280 bits, comfortably over the 100-bit floor.
    let tokens: Vec<String> = (0u32..40).map(|i| b64.encode(i.to_le_bytes())).collect();

    let out = reg
        .dispatch(
            "sequencer.analyze",
            json!({ "tokens_b64": tokens }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .unwrap();
    let session = &out["session"];
    assert_eq!(session["n_tokens"], 40);
    assert!(session["total_bits"].as_u64().unwrap() >= 100);
    assert!(session["fips_tests"].as_array().unwrap().len() > 1);
}

#[tokio::test]
async fn analyze_errors_on_too_few_bits() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let b64 = base64::engine::general_purpose::STANDARD;
    let err = reg
        .dispatch(
            "sequencer.analyze",
            json!({ "tokens_b64": [b64.encode(b"x")] }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("insufficient bits");
    assert!(err.to_string().contains("sequencer.analyze"));
}

#[tokio::test]
async fn collect_from_intruder_pulls_the_extract_column() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let port = spawn_token_server().await;
    let b64 = base64::engine::general_purpose::STANDARD;

    let raw = "GET /\u{00a7}x\u{00a7} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let launch = reg
        .dispatch(
            "intruder.launch",
            json!({
                "scheme": "http",
                "host": "127.0.0.1",
                "port": port,
                "raw_template_b64": b64.encode(raw.as_bytes()),
                "attack_type": "sniper",
                "payload_sets": [ { "kind": "list", "values": ["a", "b", "c"] } ],
                "grep_config": {
                    "extract_rules": [
                        { "name": "tok", "pattern": "token=(\\w+)", "group": 1, "scope": "body_only" }
                    ]
                }
            }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("launch");
    let attack_id = launch["attack_id"].as_str().unwrap().to_string();

    // Wait for the attack to finish.
    for _ in 0..200 {
        let st = reg
            .dispatch(
                "intruder.get_results",
                json!({ "attack_id": attack_id }),
                &h.deps,
                &AutoAllowGateway,
                "test",
                "unit",
            )
            .await
            .unwrap();
        if st["state"] != "running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let out = reg
        .dispatch(
            "sequencer.collect_from_intruder",
            json!({ "attack_id": attack_id, "extract": "tok" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("collect");
    let tokens = out["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 3, "three requests, three extracts");
    assert!(tokens.iter().all(|t| t == "ABC12"));
}

#[tokio::test]
async fn collect_from_intruder_errors_on_unknown_attack() {
    let h = common::harness(common::allow_all()).await;
    let reg = registry();
    let err = reg
        .dispatch(
            "sequencer.collect_from_intruder",
            json!({ "attack_id": uuid::Uuid::now_v7().to_string(), "extract": "tok" }),
            &h.deps,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("unknown attack");
    assert!(err.to_string().contains("unknown attack"));
}
