//! Behaviour tests for the capability bus. Everything a driver depends on:
//! register, list, dispatch, error envelope, approval gating, schema export.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use artemis_capability_bus::{
    ApprovalGateway, ApprovalRequest, ApprovalResponse, AutoAllowGateway, Tier, ToolCtx, ToolError,
    ToolHandler, ToolRegistry,
};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

// --- fixture tools --------------------------------------------------------

#[derive(Debug, Default)]
struct Ctx;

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
impl ToolHandler<Ctx> for Echo {
    fn name(&self) -> &'static str {
        "test.echo"
    }
    fn description(&self) -> &'static str {
        "Return the input prefixed with 'echoed: '."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = EchoArgs;
    type Output = EchoOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, Ctx>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        Ok(EchoOut {
            echoed: format!("echoed: {}", args.msg),
        })
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DangerousArgs {
    #[allow(dead_code)]
    target: String,
}

#[derive(Debug, Serialize, JsonSchema)]
struct DangerousOut;

struct Dangerous;

#[async_trait]
impl ToolHandler<Ctx> for Dangerous {
    fn name(&self) -> &'static str {
        "test.danger"
    }
    fn description(&self) -> &'static str {
        "Would do something risky."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = DangerousArgs;
    type Output = DangerousOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, Ctx>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        Ok(DangerousOut)
    }
}

// --- gateways used by the tests ------------------------------------------

struct DenyAll;

#[async_trait]
impl ApprovalGateway for DenyAll {
    async fn request(&self, _req: ApprovalRequest) -> ApprovalResponse {
        ApprovalResponse::Denied("test says no".into())
    }
}

struct PendingHigh;

#[async_trait]
impl ApprovalGateway for PendingHigh {
    async fn request(&self, req: ApprovalRequest) -> ApprovalResponse {
        match req.tier {
            Tier::High => ApprovalResponse::Pending,
            _ => ApprovalResponse::Granted,
        }
    }
}

struct CountingGateway {
    seen: AtomicUsize,
}

#[async_trait]
impl ApprovalGateway for CountingGateway {
    async fn request(&self, _req: ApprovalRequest) -> ApprovalResponse {
        self.seen.fetch_add(1, Ordering::SeqCst);
        ApprovalResponse::Granted
    }
}

// --- tests ---------------------------------------------------------------

#[tokio::test]
async fn register_and_list() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    assert!(reg.register(Echo).is_none(), "fresh register returns None");
    reg.register(Dangerous);
    let names: Vec<_> = reg.list().into_iter().map(|t| t.name).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"test.echo"));
    assert!(names.contains(&"test.danger"));
}

#[tokio::test]
async fn dispatch_round_trip() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    reg.register(Echo);
    let ctx = Ctx;
    let out = reg
        .dispatch(
            "test.echo",
            json!({"msg": "hi"}),
            &ctx,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect("dispatch succeeds");
    assert_eq!(out["echoed"], "echoed: hi");
}

#[tokio::test]
async fn unknown_tool_is_not_found() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    let err = reg
        .dispatch(
            "no.such.tool",
            json!({}),
            &Ctx,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("should fail");
    assert!(matches!(err, ToolError::NotFound(ref n) if n == "no.such.tool"));
}

#[tokio::test]
async fn bad_args_are_invalid_args() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    reg.register(Echo);
    let err = reg
        .dispatch(
            "test.echo",
            json!({"msg": 42}),
            &Ctx,
            &AutoAllowGateway,
            "test",
            "unit",
        )
        .await
        .expect_err("int instead of string");
    assert!(matches!(err, ToolError::InvalidArgs(_)));
}

#[tokio::test]
async fn gateway_denial_blocks_the_call() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    reg.register(Echo);
    let err = reg
        .dispatch(
            "test.echo",
            json!({"msg": "hi"}),
            &Ctx,
            &DenyAll,
            "test",
            "unit",
        )
        .await
        .expect_err("deny-all rejects");
    assert!(matches!(err, ToolError::Denied(_)));
}

#[tokio::test]
async fn pending_high_tier_surfaces_as_requires_approval() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    reg.register(Echo);
    reg.register(Dangerous);
    let low = reg
        .dispatch(
            "test.echo",
            json!({"msg": "ok"}),
            &Ctx,
            &PendingHigh,
            "test",
            "unit",
        )
        .await;
    assert!(low.is_ok(), "low-tier flows through");
    let high = reg
        .dispatch(
            "test.danger",
            json!({"target": "example.com"}),
            &Ctx,
            &PendingHigh,
            "test",
            "unit",
        )
        .await
        .expect_err("high-tier blocks");
    assert!(matches!(high, ToolError::RequiresApproval));
}

#[tokio::test]
async fn gateway_sees_every_dispatch() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    reg.register(Echo);
    let gw = Arc::new(CountingGateway {
        seen: AtomicUsize::new(0),
    });
    for i in 0..5 {
        reg.dispatch(
            "test.echo",
            json!({"msg": i.to_string()}),
            &Ctx,
            gw.as_ref(),
            "test",
            "unit",
        )
        .await
        .unwrap();
    }
    assert_eq!(gw.seen.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn tool_info_carries_a_real_input_schema() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    reg.register(Echo);
    let info = reg.list().pop().unwrap();
    assert_eq!(info.name, "test.echo");
    assert_eq!(info.tier, Tier::Low);
    let schema_json = serde_json::to_value(&info.input_schema).unwrap();
    assert_eq!(schema_json["type"], "object");
    assert_eq!(schema_json["properties"]["msg"]["type"], "string");
    assert!(schema_json["required"]
        .as_array()
        .map(|a| a.iter().any(|v| v == "msg"))
        .unwrap_or(false));
}

#[tokio::test]
async fn registering_same_name_twice_returns_the_previous() {
    let reg: ToolRegistry<Ctx> = ToolRegistry::new();
    assert!(reg.register(Echo).is_none());
    assert!(
        reg.register(Echo).is_some(),
        "second register returns the shadowed handler"
    );
    assert_eq!(reg.list().len(), 1);
}
