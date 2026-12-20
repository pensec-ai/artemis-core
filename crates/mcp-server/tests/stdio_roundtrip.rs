//! End-to-end integration tests: drive the real `BusAdapter` through an
//! in-process rmcp client over a duplex pipe. No subprocesses, no real
//! Artemis engines — a toy `TestCtx` + fake tools let us assert the
//! adapter's protocol-level behaviour without pulling the full engine
//! stack into the test binary.
//!
//! Covers: initialize handshake, tools/list, tools/call success, unknown
//! tool (-32601), invalid args (-32602), gateway deny → is_error=true,
//! gateway pending (High tier) → is_error=true with pending-approval text.

use std::sync::Arc;

use artemis_audit::AuditWriter;
use artemis_capability_bus::{
    ApprovalGateway, ApprovalRequest, ApprovalResponse, ArcGateway, AutoAllowGateway, Tier,
    ToolCtx, ToolError, ToolHandler, ToolRegistry,
};
use artemis_mcp_server::BusAdapter;
use async_trait::async_trait;
use rmcp::model::CallToolRequestParams;
use rmcp::{ClientHandler, ServiceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tempfile::tempdir;

// -------------------------- fixtures -------------------------------------

#[derive(Debug, Default)]
struct TestCtx;

#[derive(Debug, Deserialize, JsonSchema)]
struct EchoArgs {
    msg: String,
}
#[derive(Debug, Serialize, JsonSchema)]
struct EchoOut {
    echoed: String,
}
struct Echo;

#[async_trait]
impl ToolHandler<TestCtx> for Echo {
    fn name(&self) -> &'static str {
        "demo.echo"
    }
    fn description(&self) -> &'static str {
        "Echo the input back."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = EchoArgs;
    type Output = EchoOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, TestCtx>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        Ok(EchoOut {
            echoed: format!("echoed: {}", args.msg),
        })
    }
}

/// A dynamic tool (like a plugin tool): JSON in, a bare string out.
struct Shout;

#[async_trait]
impl ToolHandler<TestCtx> for Shout {
    fn name(&self) -> &'static str {
        "demo.shout"
    }
    fn description(&self) -> &'static str {
        "Upper-case the input; returns a bare string."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = serde_json::Value;
    type Output = serde_json::Value;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, TestCtx>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        Ok(serde_json::Value::String(
            args["msg"].as_str().unwrap_or_default().to_uppercase(),
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DangerArgs {
    #[allow(dead_code)]
    target: String,
}
#[derive(Debug, Serialize, JsonSchema)]
struct DangerOut;

struct Danger;

#[async_trait]
impl ToolHandler<TestCtx> for Danger {
    fn name(&self) -> &'static str {
        "demo.danger"
    }
    fn description(&self) -> &'static str {
        "A High-tier tool used to exercise the approval path."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = DangerArgs;
    type Output = DangerOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, TestCtx>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        Ok(DangerOut)
    }
}

/// Gateway that always denies.
struct DenyAll;
#[async_trait]
impl ApprovalGateway for DenyAll {
    async fn request(&self, _req: ApprovalRequest) -> ApprovalResponse {
        ApprovalResponse::Denied("test says no".into())
    }
}

/// Gateway that returns Pending for High and Granted for everything else.
struct PendingHigh;
#[async_trait]
impl ApprovalGateway for PendingHigh {
    async fn request(&self, req: ApprovalRequest) -> ApprovalResponse {
        if req.tier == Tier::High {
            ApprovalResponse::Pending
        } else {
            ApprovalResponse::Granted
        }
    }
}

#[derive(Debug, Clone, Default)]
struct NullClient;

impl ClientHandler for NullClient {}

async fn make_adapter(gateway: ArcGateway) -> (BusAdapter<TestCtx>, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let audit = AuditWriter::open(dir.path().join("audit.jsonl"))
        .await
        .expect("audit open");
    let reg: Arc<ToolRegistry<TestCtx>> = Arc::new(ToolRegistry::new());
    reg.register(Echo);
    reg.register(Danger);
    reg.register(Shout);
    let deps = Arc::new(TestCtx);
    (BusAdapter::new(reg, deps, gateway, audit), dir)
}

/// Spin the adapter on one half of a duplex pipe, return a connected client.
async fn connect(
    adapter: BusAdapter<TestCtx>,
) -> rmcp::service::RunningService<rmcp::RoleClient, NullClient> {
    let (server_t, client_t) = tokio::io::duplex(16 * 1024);
    tokio::spawn(async move {
        if let Ok(running) = adapter.serve(server_t).await {
            let _ = running.waiting().await;
        }
    });
    NullClient.serve(client_t).await.expect("client connect")
}

// -------------------------- tests ----------------------------------------

#[tokio::test]
async fn initialize_and_list_tools_advertises_the_catalogue() {
    let (adapter, _dir) = make_adapter(Arc::new(AutoAllowGateway)).await;
    let client = connect(adapter).await;

    // peer_info is populated by the handshake.
    let info = client.peer_info().expect("peer info");
    let server_info = info.server_info.as_ref().expect("server_info");
    assert_eq!(server_info.name, "artemis");
    assert!(
        info.capabilities.tools.is_some(),
        "tools capability advertised"
    );

    let tools = client.list_all_tools().await.expect("list_tools");
    let names: Vec<_> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(names.contains(&"demo.echo"), "names: {names:?}");
    assert!(names.contains(&"demo.danger"), "names: {names:?}");
    // Each tool carries a non-empty description + an object input_schema.
    let echo = tools.iter().find(|t| t.name == "demo.echo").unwrap();
    assert!(echo
        .description
        .as_deref()
        .map(|d| !d.is_empty())
        .unwrap_or(false));
    let schema = &*echo.input_schema;
    assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));

    client.cancel().await.ok();
}

#[tokio::test]
async fn call_tool_round_trips_structured_content() {
    let (adapter, _dir) = make_adapter(Arc::new(AutoAllowGateway)).await;
    let client = connect(adapter).await;

    let call = client
        .call_tool(
            CallToolRequestParams::new("demo.echo").with_arguments(
                serde_json::json!({"msg": "hi"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("call_tool");

    assert_eq!(call.is_error, Some(false));
    let structured = call
        .structured_content
        .as_ref()
        .expect("structured_content");
    assert_eq!(structured["echoed"], "echoed: hi");

    // Text block is a pretty-printed form of the same JSON.
    let text = call
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(text.contains("\"echoed\""), "text content: {text}");

    client.cancel().await.ok();
}

#[tokio::test]
async fn unknown_tool_returns_method_not_found() {
    let (adapter, _dir) = make_adapter(Arc::new(AutoAllowGateway)).await;
    let client = connect(adapter).await;

    let err = client
        .call_tool(CallToolRequestParams::new("demo.nope"))
        .await
        .expect_err("should fail");
    // The service error wraps the McpError; -32601 is METHOD_NOT_FOUND.
    let msg = err.to_string();
    assert!(
        msg.contains("-32601") || msg.to_lowercase().contains("method"),
        "unexpected error: {msg}"
    );
    client.cancel().await.ok();
}

#[tokio::test]
async fn invalid_args_returns_invalid_params() {
    let (adapter, _dir) = make_adapter(Arc::new(AutoAllowGateway)).await;
    let client = connect(adapter).await;

    let err = client
        .call_tool(
            CallToolRequestParams::new("demo.echo")
                .with_arguments(serde_json::json!({"msg": 42}).as_object().unwrap().clone()),
        )
        .await
        .expect_err("int for a string field");
    let msg = err.to_string();
    assert!(
        msg.contains("-32602") || msg.to_lowercase().contains("invalid"),
        "unexpected error: {msg}"
    );
    client.cancel().await.ok();
}

#[tokio::test]
async fn gateway_denial_surfaces_as_tool_level_error() {
    let (adapter, _dir) = make_adapter(Arc::new(DenyAll)).await;
    let client = connect(adapter).await;

    // Denial is a *tool-level* error (is_error=true + a text payload the
    // model can read), not a protocol error. The call still succeeds at
    // the JSON-RPC layer.
    let call = client
        .call_tool(
            CallToolRequestParams::new("demo.echo").with_arguments(
                serde_json::json!({"msg": "please"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("JSON-RPC succeeds even when tool is denied");
    assert_eq!(call.is_error, Some(true));
    let text = call
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(text.starts_with("denied:"), "text: {text}");
    client.cancel().await.ok();
}

#[tokio::test]
async fn pending_high_tier_tool_returns_pending_approval_text() {
    let (adapter, _dir) = make_adapter(Arc::new(PendingHigh)).await;
    let client = connect(adapter).await;

    let call = client
        .call_tool(
            CallToolRequestParams::new("demo.danger").with_arguments(
                serde_json::json!({"target": "x.com"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("JSON-RPC succeeds; the pending state is in the result");
    assert_eq!(call.is_error, Some(true));
    let text = call
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(text.contains("pending"), "text: {text}");

    // The sibling Low-tier echo still works under the same gateway.
    let ok = client
        .call_tool(
            CallToolRequestParams::new("demo.echo").with_arguments(
                serde_json::json!({"msg": "ok"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("low-tier passes");
    assert_eq!(ok.is_error, Some(false));

    client.cancel().await.ok();
}

#[tokio::test]
async fn scalar_results_are_text_only_and_dynamic_tools_publish_no_output_schema() {
    let (adapter, _dir) = make_adapter(Arc::new(AutoAllowGateway)).await;
    let client = connect(adapter).await;

    let tools = client.list_all_tools().await.expect("tools/list");
    let shout = tools
        .iter()
        .find(|t| t.name == "demo.shout")
        .expect("listed");
    assert!(shout.output_schema.is_none(), "{:?}", shout.output_schema);
    let echo = tools
        .iter()
        .find(|t| t.name == "demo.echo")
        .expect("listed");
    assert!(echo.output_schema.is_some());

    let call = client
        .call_tool(
            CallToolRequestParams::new("demo.shout").with_arguments(
                serde_json::json!({"msg": "hi"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("call_tool");
    assert_eq!(call.is_error, Some(false));
    assert!(
        call.structured_content.is_none(),
        "MCP structured content must be an object"
    );
    let text = call
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str());
    assert_eq!(text, Some("\"HI\""));

    client.cancel().await.ok();
}

/// Reports each request, then grants it once released.
struct GrantLater {
    asked: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}
#[async_trait]
impl ApprovalGateway for GrantLater {
    async fn request(&self, _req: ApprovalRequest) -> ApprovalResponse {
        self.asked.notify_one();
        self.release.notified().await;
        ApprovalResponse::Granted
    }
}

/// Start a High-tier call, have the client leave while approval is open, then
/// grant it. Returns the single audit record.
async fn audit_after_leaving(disconnect: bool) -> serde_json::Value {
    use rmcp::model::{CallToolRequest, ClientRequest};

    let asked = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (adapter, dir) = make_adapter(Arc::new(GrantLater {
        asked: asked.clone(),
        release: release.clone(),
    }))
    .await;
    let client = connect(adapter).await;
    let params = CallToolRequestParams::new("demo.danger").with_arguments(
        serde_json::json!({"target": "x.com"})
            .as_object()
            .unwrap()
            .clone(),
    );
    let call = client
        .send_cancellable_request(
            ClientRequest::CallToolRequest(CallToolRequest::new(params)),
            rmcp::service::PeerRequestOptions::no_options(),
        )
        .await
        .unwrap();
    asked.notified().await;
    if disconnect {
        client.cancel().await.unwrap();
    } else {
        call.cancel(None).await.unwrap();
    }

    let path = dir.path().join("audit.jsonl");
    for _ in 0..500 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let log = std::fs::read_to_string(&path).unwrap_or_default();
        if log.ends_with('\n') {
            release.notify_one();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let log = std::fs::read_to_string(&path).unwrap();
            assert_eq!(log.lines().count(), 1, "{log}");
            return serde_json::from_str(log.trim()).unwrap();
        }
    }
    panic!("the abandoned call was never audited (disconnect: {disconnect})");
}

#[tokio::test]
async fn call_abandoned_by_its_client_is_denied_and_audited() {
    for disconnect in [false, true] {
        let rec = audit_after_leaving(disconnect).await;
        assert_eq!(rec["tool"], "demo.danger");
        assert_eq!(rec["outcome"], "denied", "{rec}");
    }
}
