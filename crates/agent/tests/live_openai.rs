//! Live end-to-end test against the real OpenAI API.
//!
//! Skipped unless `OPENAI_API_KEY` is set, so normal CI (and this cloud
//! container without a key) never calls out. When a key is present it
//! exercises the OpenAI path the mock can't: real `/chat/completions` SSE
//! parsing of a streamed tool call, built through `build_provider` and driven
//! by the full `AgentRunner`, against a real model. Uses `gpt-4o-mini` (cheap)
//! and a Low-tier tool so there's no approval friction.

use std::sync::Arc;

use artemis_agent::capability::CapabilitySet;
use artemis_agent::provider::{build_provider, CompatFlags, ProviderConfig, ProviderKind, Secret};
use artemis_agent::{AgentEvent, AgentRunner, AgentSession, TurnEndReason};
use artemis_capability_bus::AutoAllowGateway;
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

mod common;

const MODEL: &str = "gpt-4o-mini";

fn key() -> Option<String> {
    std::env::var("OPENAI_API_KEY")
        .ok()
        .filter(|k| !k.is_empty())
}

fn config(k: String) -> ProviderConfig {
    ProviderConfig {
        kind: ProviderKind::Openai,
        api_key: Secret::new(k),
        base_url: None, // defaults to https://api.openai.com/v1
        default_model: MODEL.to_string(),
        flags: CompatFlags {
            native_tool_use: true,
            streaming: true,
            prompt_caching: false,
        },
    }
}

#[tokio::test]
#[ignore = "requires OPENAI_API_KEY; run with --ignored"]
async fn live_smoke_validates_the_key() {
    let Some(k) = key() else {
        eprintln!("skip: OPENAI_API_KEY not set");
        return;
    };
    let provider = build_provider(config(k)).expect("provider should build");
    provider.smoke(MODEL).await.expect("smoke should succeed");
}

#[tokio::test]
#[ignore = "requires OPENAI_API_KEY; run with --ignored"]
async fn live_react_loop_runs_a_real_tool_call() {
    let Some(k) = key() else {
        eprintln!("skip: OPENAI_API_KEY not set");
        return;
    };

    let h = common::harness().await;
    let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
    let session = Arc::new(Mutex::new(AgentSession::new(
        MODEL,
        "openai",
        "You are a test agent. When asked to transform data, you MUST use \
         the decoder.transform tool rather than doing it yourself."
            .to_string(),
    )));

    let runner = AgentRunner {
        session,
        provider: build_provider(config(k)).expect("provider should build"),
        registry: h.registry.clone(),
        deps: h.deps.clone(),
        gateway: Arc::new(AutoAllowGateway),
        capability: Arc::new(CapabilitySet::default()),
        events: tx,
        cancel: CancellationToken::new(),
        tool_schemas: AgentRunner::tool_schemas_from(&h.registry),
        session_id: "live-openai-session".to_string(),
    };

    let collector = tokio::spawn(async move {
        let mut evs = Vec::new();
        while let Some(e) = rx.recv().await {
            evs.push(e);
        }
        evs
    });

    runner
        .run_turn(
            "Use the decoder.transform tool to base64-encode the exact string \
             \"artemis\" (input_b64 is the base64 of the raw bytes, op \"base64\", \
             direction \"encode\"). Then tell me the resulting string."
                .to_string(),
        )
        .await
        .expect("turn should complete");
    drop(runner);

    let events = collector.await.unwrap();

    // The model actually called decoder.transform through our OpenAI provider…
    let called = events.iter().any(
        |e| matches!(e, AgentEvent::ToolCallStart { name, .. } if name == "decoder.transform"),
    );
    assert!(
        called,
        "model should have called decoder.transform; events: {events:#?}"
    );

    // …the tool ran successfully…
    let ok = events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallResult { ok: true, .. }));
    assert!(ok, "decoder.transform should have returned ok");

    // …and the turn ended naturally with a final answer mentioning the value.
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::TurnEnd {
            reason: TurnEndReason::Natural
        }
    )));
    let answer: String = events
        .iter()
        .filter_map(|e| match e {
            AgentEvent::Text { text } => Some(text.clone()),
            _ => None,
        })
        .collect();
    // base64("artemis") == "YXJ0ZW1pcw=="
    assert!(
        answer.contains("YXJ0ZW1pcw=="),
        "final answer should contain the encoded value; got: {answer}"
    );
}
