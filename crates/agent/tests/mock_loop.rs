//! The core: drive AgentRunner::run_turn against a scripted MockProvider
//! and assert the ReAct loop behaves — tool dispatch, approval, denial,
//! cancellation, cap-hit.

use std::sync::Arc;

use artemis_agent::capability::{ApprovalPolicy, CapabilitySet, Mode};
use artemis_agent::provider::MockTurn;
use artemis_agent::{
    AgentEvent, AgentRunner, AgentSession, MockProvider, TokenBudget, TurnEndReason,
};
use artemis_capability_bus::{
    ApprovalGateway, ApprovalRequest, ApprovalResponse, AutoAllowGateway,
};
use async_trait::async_trait;
use serde_json::json;
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

mod common;

/// Collect every AgentEvent emitted during a turn.
async fn collect(mut rx: mpsc::Receiver<AgentEvent>) -> Vec<AgentEvent> {
    let mut out = Vec::new();
    while let Some(ev) = rx.recv().await {
        out.push(ev);
    }
    out
}

fn runner(
    h: &common::Harness,
    provider: Arc<dyn artemis_agent::LlmProvider>,
    gateway: Arc<dyn ApprovalGateway>,
    capability: CapabilitySet,
    events: mpsc::Sender<AgentEvent>,
    cancel: CancellationToken,
) -> AgentRunner {
    let session = Arc::new(Mutex::new(AgentSession::new(
        "mock-model",
        "mock",
        "you are a test agent".to_string(),
    )));
    let tool_schemas = AgentRunner::tool_schemas_from(&h.registry);
    AgentRunner {
        session,
        provider,
        registry: h.registry.clone(),
        deps: h.deps.clone(),
        gateway,
        capability: Arc::new(capability),
        events,
        cancel,
        tool_schemas,
        session_id: "test-session".to_string(),
    }
}

struct DenyGateway;
#[async_trait]
impl ApprovalGateway for DenyGateway {
    async fn request(&self, _r: ApprovalRequest) -> ApprovalResponse {
        ApprovalResponse::Denied("test denies".into())
    }
}

struct GrantGateway;
#[async_trait]
impl ApprovalGateway for GrantGateway {
    async fn request(&self, r: ApprovalRequest) -> ApprovalResponse {
        assert_eq!(r.source, "agent");
        ApprovalResponse::Granted
    }
}

#[tokio::test]
async fn text_only_turn_ends_naturally() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let provider = Arc::new(MockProvider::new(vec![MockTurn::final_text("hello there")]));
    let r = runner(
        &h,
        provider,
        Arc::new(AutoAllowGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    r.run_turn("hi".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    assert!(events
        .iter()
        .any(|e| matches!(e, AgentEvent::Text { text } if text == "hello there")));
    assert!(matches!(
        events.last(),
        Some(AgentEvent::TurnEnd {
            reason: TurnEndReason::Natural
        })
    ));
}

#[tokio::test]
async fn low_tier_tool_call_dispatches_and_feeds_result_back() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    // Turn 0: call decoder.transform. Turn 1: final text.
    let provider = Arc::new(MockProvider::new(vec![
        MockTurn::tool_call(
            "call_1",
            "decoder.transform",
            json!({"input_b64":"YXJ0ZW1pcw==","op":"base64","direction":"encode"}),
        ),
        MockTurn::final_text("the base64 is YXJ0ZW1pcw=="),
    ]));
    let r = runner(
        &h,
        provider.clone(),
        Arc::new(AutoAllowGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    r.run_turn("encode artemis".into()).await.unwrap();
    // Two provider turns were consumed (tool call, then final).
    assert_eq!(provider.consumed(), 2);
    drop(r);
    let events = collect(rx).await;

    // decoder.transform is Low → ran without approval.
    let started = events.iter().find_map(|e| match e {
        AgentEvent::ToolCallStart { name, tier, .. } => Some((name.clone(), tier.clone())),
        _ => None,
    });
    assert_eq!(
        started,
        Some(("decoder.transform".to_string(), "low".to_string()))
    );
    let result_ok = events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallResult { ok: true, .. }));
    assert!(result_ok, "tool result should be ok");
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::TurnEnd {
            reason: TurnEndReason::Natural
        }
    )));
}

#[tokio::test]
async fn high_tier_tool_requires_approval_and_runs_when_granted() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    // repeater.send is High → needs approval. Point it at a host; the
    // engine will try to connect and fail (no server), but the capability
    // + approval path is what we're testing.
    let provider = Arc::new(MockProvider::new(vec![
        MockTurn::tool_call(
            "call_1",
            "repeater.send",
            json!({
                "scheme":"http","host":"127.0.0.1","port":59999,
                "raw_b64": base64_encode(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            }),
        ),
        MockTurn::final_text("done"),
    ]));
    let r = runner(
        &h,
        provider,
        Arc::new(GrantGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    r.run_turn("send a request".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AgentEvent::ToolCallNeedsApproval { name, .. } if name == "repeater.send"
        )),
        "should have asked for approval"
    );
    // It was granted, so a ToolCallStart followed.
    assert!(events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallStart { name, .. } if name == "repeater.send")));
}

#[tokio::test]
async fn a_chat_over_budget_keeps_its_reply_and_sends_nothing_more() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let provider = Arc::new(MockProvider::new(vec![
        MockTurn::final_text("first"),
        MockTurn::final_text("second"),
    ]));
    let r = runner(
        &h,
        provider,
        Arc::new(GrantGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    r.session.lock().await.budget = Arc::new(TokenBudget::with_caps(10, None));
    r.run_turn("one".into()).await.unwrap();
    assert_eq!(
        r.session.lock().await.messages.len(),
        2,
        "the reply is kept"
    );
    r.run_turn("two".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    let has_text = |want: &str| {
        events
            .iter()
            .any(|e| matches!(e, AgentEvent::Text { text } if text == want))
    };
    assert!(has_text("first") && !has_text("second"));
    assert!(events.iter().any(
        |e| matches!(e, AgentEvent::Error { message } if message.contains("reached its budget"))
    ));
}

#[tokio::test]
async fn tools_do_not_run_once_the_budget_is_reached() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let call = MockTurn::tool_call("call_1", "proxy.status", json!({}));
    let r = runner(
        &h,
        Arc::new(MockProvider::new(vec![call])),
        Arc::new(GrantGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    r.session.lock().await.budget = Arc::new(TokenBudget::with_caps(10, None));
    r.run_turn("status".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    assert!(!events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallStart { .. })));
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));
}

#[tokio::test]
async fn unknown_tool_fails_without_asking() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let provider = Arc::new(MockProvider::new(vec![
        MockTurn::tool_call("call_1", "notes.recall.", json!({})),
        MockTurn::final_text("ok"),
    ]));
    let r = runner(
        &h,
        provider,
        Arc::new(GrantGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    r.run_turn("recall".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    assert!(!events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallNeedsApproval { .. })));
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::ToolCallResult { ok: false, summary, .. }
            if summary == "unknown tool: notes.recall."
    )));
}

#[tokio::test]
async fn denied_high_tier_tool_feeds_denial_back() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let provider = Arc::new(MockProvider::new(vec![
        MockTurn::tool_call(
            "call_1",
            "intruder.launch",
            json!({"scheme":"http","host":"x","port":80,"raw_template_b64":"","attack_type":"sniper","payload_sets":[]}),
        ),
        MockTurn::final_text("ok, skipped"),
    ]));
    let r = runner(
        &h,
        provider,
        Arc::new(DenyGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    r.run_turn("attack it".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    // intruder.launch is Critical → a ToolCallStart is emitted for the ATTEMPT
    // (so denied calls still land in the audit chain), then approval is asked
    // and denied → a denied ToolCallResult, and the tool never runs.
    assert!(events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallNeedsApproval { .. })));
    // Exactly one Start — for the attempt, before the capability check.
    let starts = events
        .iter()
        .filter(
            |e| matches!(e, AgentEvent::ToolCallStart { name, .. } if name == "intruder.launch"),
        )
        .count();
    assert_eq!(starts, 1, "attempt emits exactly one ToolCallStart");
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::ToolCallResult { ok: false, summary, .. } if summary.contains("denied")
    )));
    // It was denied, so no successful result was ever produced.
    assert!(!events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallResult { ok: true, .. })));
}

#[tokio::test]
async fn error_tool_result_is_wrapped_in_untrusted_envelope() {
    // A tool that returns Err (here decoder.transform with invalid base64)
    // must have its error text wrapped in the nonce-delimited untrusted
    // envelope before being fed back to the model — a tool error can echo
    // attacker-controlled bytes, so it must not be able to impersonate
    // operator/system input. Regression for the previously-UNWRAPPED Err arm.
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let provider = Arc::new(MockProvider::new(vec![
        MockTurn::tool_call(
            "call_err",
            "decoder.transform",
            // Not valid base64 → the decoder returns a dispatch error.
            json!({"input_b64": "!!!not-base64!!!", "op": "base64", "direction": "decode"}),
        ),
        MockTurn::final_text("handled the error"),
    ]));
    // decoder.transform is Low → runs without approval.
    let session = Arc::new(Mutex::new(AgentSession::new(
        "mock-model",
        "mock",
        "you are a test agent".to_string(),
    )));
    let r = AgentRunner {
        session: session.clone(),
        provider,
        registry: h.registry.clone(),
        deps: h.deps.clone(),
        gateway: Arc::new(AutoAllowGateway),
        capability: Arc::new(CapabilitySet::default()),
        events: tx,
        cancel: CancellationToken::new(),
        tool_schemas: AgentRunner::tool_schemas_from(&h.registry),
        session_id: "test-session".to_string(),
    };
    r.run_turn("decode this".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    // The event stream still surfaces the error as a failed result.
    assert!(events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallResult { ok: false, .. })));

    // The MESSAGE fed back to the model must be an error tool-result whose
    // text is wrapped in the untrusted envelope for decoder.transform.
    let guard = session.lock().await;
    let wrapped = guard.messages.iter().any(|m| {
        m.content.iter().any(|b| {
            matches!(
                b,
                artemis_agent::provider::ContentBlock::ToolResult { text, is_error, .. }
                    if *is_error
                        && text.contains("<untrusted_data source=\"decoder.transform\"")
                        && text.contains("</untrusted_data")
            )
        })
    });
    assert!(
        wrapped,
        "error tool-result must be wrapped in the untrusted-data envelope"
    );
}

#[tokio::test]
async fn cancellation_ends_turn_as_cancelled() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    // Slow provider so we can cancel mid-stream.
    let provider = Arc::new(MockProvider::new(vec![MockTurn::final_text("slow answer")]).slow());
    let r = runner(
        &h,
        provider,
        Arc::new(AutoAllowGateway),
        CapabilitySet::default(),
        tx,
        cancel.clone(),
    );
    // Cancel almost immediately.
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        cancel.cancel();
    });
    r.run_turn("hi".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::TurnEnd {
            reason: TurnEndReason::Cancelled
        }
    )));
}

#[tokio::test]
async fn deny_mode_blocks_without_asking() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let mut cap = CapabilitySet {
        policy: ApprovalPolicy {
            low: Mode::Auto,
            medium: Mode::Auto,
            high: Mode::Deny,
            critical: Mode::Deny,
        },
        ..CapabilitySet::default()
    };
    // make sure overrides table present
    cap.tier_overrides = artemis_agent::capability::default_tier_table();
    let provider = Arc::new(MockProvider::new(vec![
        MockTurn::tool_call(
            "c1",
            "repeater.send",
            json!({"scheme":"http","host":"x","port":80,"raw_b64":""}),
        ),
        MockTurn::final_text("skipped"),
    ]));
    let r = runner(
        &h,
        provider,
        Arc::new(DenyGateway),
        cap,
        tx,
        CancellationToken::new(),
    );
    r.run_turn("go".into()).await.unwrap();
    drop(r);
    let events = collect(rx).await;
    // Deny mode → no approval request at all, straight to a denied result.
    assert!(!events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallNeedsApproval { .. })));
    assert!(events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallResult { ok: false, .. })));
}

fn base64_encode(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

#[tokio::test]
async fn a_stopped_chat_continues_and_answers_open_calls() {
    use artemis_agent::provider::{ContentBlock, Message, Role};

    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let provider = Arc::new(MockProvider::new(vec![MockTurn::final_text("back")]));
    let r = runner(
        &h,
        provider.clone(),
        Arc::new(AutoAllowGateway),
        CapabilitySet::default(),
        tx,
        CancellationToken::new(),
    );
    {
        let mut s = r.session.lock().await;
        s.messages.push(Message::user_text("go"));
        s.messages
            .push(Message::assistant(vec![ContentBlock::ToolUse {
                id: "open".into(),
                name: "decoder.transform".into(),
                input: json!({}),
            }]));
        s.kill();
    }
    r.run_turn("continue".into()).await.unwrap();
    assert_eq!(provider.consumed(), 1, "the stop does not carry over");

    let roles: Vec<Role> = r
        .session
        .lock()
        .await
        .messages
        .iter()
        .map(|m| m.role)
        .collect();
    assert_eq!(
        roles,
        [
            Role::User,
            Role::Assistant,
            Role::Tool,
            Role::User,
            Role::Assistant
        ]
    );
    drop(r);
    collect(rx).await;
}

/// Signals when asked, then never answers.
struct SilentGateway(Arc<tokio::sync::Notify>);
#[async_trait]
impl ApprovalGateway for SilentGateway {
    async fn request(&self, _r: ApprovalRequest) -> ApprovalResponse {
        self.0.notify_one();
        std::future::pending().await
    }
}

fn tool_calls(calls: &[(&str, &str, serde_json::Value)]) -> MockTurn {
    use artemis_agent::provider::{ProviderEvent, StopReason};
    let mut events = Vec::new();
    for (id, name, input) in calls {
        events.push(ProviderEvent::ToolUseStart {
            id: id.to_string(),
            name: name.to_string(),
        });
        events.push(ProviderEvent::ToolUseEnd {
            id: id.to_string(),
            full_input: input.clone(),
        });
    }
    events.push(ProviderEvent::Stop(StopReason::ToolUse));
    MockTurn::custom(events)
}

async fn result_ids(r: &AgentRunner) -> Vec<String> {
    use artemis_agent::provider::ContentBlock;
    let s = r.session.lock().await;
    s.messages
        .iter()
        .flat_map(|m| &m.content)
        .filter_map(|b| match b {
            ContentBlock::ToolResult { tool_use_id, .. } => Some(tool_use_id.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn stop_withdraws_an_open_approval_and_skips_later_calls() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let asked = Arc::new(tokio::sync::Notify::new());
    let decode = json!({"input_b64":"YQ==","op":"base64","direction":"encode"});
    let provider = Arc::new(MockProvider::new(vec![tool_calls(&[
        ("first", "scope.set", json!({"rules": []})),
        ("second", "decoder.transform", decode),
    ])]));
    let r = runner(
        &h,
        provider.clone(),
        Arc::new(SilentGateway(asked.clone())),
        CapabilitySet::default(),
        tx,
        cancel.clone(),
    );
    tokio::spawn(async move {
        asked.notified().await;
        cancel.cancel();
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), r.run_turn("go".into()))
        .await
        .expect("stop ends the turn")
        .unwrap();
    assert_eq!(provider.consumed(), 1);
    assert_eq!(result_ids(&r).await, ["first", "second"]);
    drop(r);
    let events = collect(rx).await;
    assert!(!events
        .iter()
        .any(|e| matches!(e, AgentEvent::ToolCallStart { id, .. } if id == "second")));
    assert!(matches!(
        events.last(),
        Some(AgentEvent::TurnEnd {
            reason: TurnEndReason::Cancelled
        })
    ));
}

#[tokio::test]
async fn stop_interrupts_a_running_tool() {
    let h = common::harness().await;
    let (tx, rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    // Accepts the connection and never replies, so repeater.send stays busy.
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let provider = Arc::new(MockProvider::new(vec![MockTurn::tool_call(
        "call_1",
        "repeater.send",
        json!({
            "scheme":"http","host":"127.0.0.1","port":port,
            "raw_b64": base64_encode(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        }),
    )]));
    let r = runner(
        &h,
        provider,
        Arc::new(GrantGateway),
        CapabilitySet::default(),
        tx,
        cancel.clone(),
    );
    let stop = tokio::spawn(async move {
        let conn = target.accept().await.unwrap();
        cancel.cancel();
        conn
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), r.run_turn("go".into()))
        .await
        .expect("stop ends the turn")
        .unwrap();
    let _conn = stop.await.unwrap();
    assert_eq!(result_ids(&r).await, ["call_1"]);
    drop(r);
    let events = collect(rx).await;
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::ToolCallResult { ok: false, summary, .. } if summary.starts_with("stopped")
    )));
}
