//! Behavioural tests for the gateway state machine extracted into
//! [`GatewayState`]. The full `GuiApprovalGateway` is a thin Tauri
//! emit-wrapper around this; the walkthrough covers the emit path
//! end-to-end against a real webview.

use artemis_capability_bus::ApprovalResponse;
use artemis_ipc::mcp::{GatewayState, PendingApproval};

fn fake_pending(tool: &str) -> PendingApproval {
    PendingApproval {
        id: String::new(),
        tool: tool.to_string(),
        tier: "high".to_string(),
        source: "test".to_string(),
        client: "cursor/0.42".to_string(),
        args_preview: r#"{"target":"example.com"}"#.to_string(),
    }
}

#[tokio::test]
async fn enqueue_then_grant_resolves_the_future() {
    let s = GatewayState::new();
    let (id, rx) = s.enqueue(fake_pending("intruder.launch"));

    // snapshot sees the pending row.
    let snap = s.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].id, id.to_string());

    assert!(s.resolve(id, true));

    let resp = rx.await.expect("oneshot delivered");
    assert!(matches!(resp, ApprovalResponse::Granted));
    assert!(s.snapshot().is_empty());
}

#[tokio::test]
async fn enqueue_then_deny_resolves_with_denied() {
    let s = GatewayState::new();
    let (id, rx) = s.enqueue(fake_pending("intruder.launch"));
    assert!(s.resolve(id, false));
    let resp = rx.await.unwrap();
    match resp {
        ApprovalResponse::Denied(reason) => {
            assert_eq!(reason, "operator denied");
        }
        other => panic!("expected Denied, got {other:?}"),
    }
}

#[tokio::test]
async fn resolving_unknown_id_is_a_noop() {
    let s = GatewayState::new();
    let bogus = uuid::Uuid::now_v7();
    assert!(!s.resolve(bogus, true));
    assert!(s.snapshot().is_empty());
}

#[tokio::test]
async fn multiple_pending_resolve_independently() {
    let s = GatewayState::new();
    let (id1, rx1) = s.enqueue(fake_pending("intruder.launch"));
    let (id2, rx2) = s.enqueue(fake_pending("scanner.active"));
    assert_eq!(s.snapshot().len(), 2);
    assert!(s.resolve(id2, false));
    assert_eq!(s.snapshot().len(), 1);
    assert!(s.resolve(id1, true));
    assert!(s.snapshot().is_empty());

    assert!(matches!(rx1.await.unwrap(), ApprovalResponse::Granted));
    match rx2.await.unwrap() {
        ApprovalResponse::Denied(_) => {}
        other => panic!("expected Denied, got {other:?}"),
    }
}

#[tokio::test]
async fn discard_drops_without_sending() {
    let s = GatewayState::new();
    let (id, rx) = s.enqueue(fake_pending("x"));
    s.discard(id);
    assert!(s.snapshot().is_empty());
    // Receiver sees the sender dropped → RecvError.
    assert!(rx.await.is_err());
}
