use async_trait::async_trait;
use schemars::{schema_for, JsonSchema, Schema};
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Arc;

use crate::error::ToolError;

/// Risk tier for a tool. Low/Medium auto-dispatch; High opens an approval modal.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Low,
    Medium,
    High,
}

/// Static metadata the registry publishes for discovery.
#[derive(Clone, Debug, Serialize)]
pub struct ToolInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub tier: Tier,
    pub input_schema: Schema,
    pub output_schema: Schema,
}

/// Per-call context passed to every tool handler.
pub struct ToolCtx<'a, Ctx> {
    pub state: &'a Ctx,
    pub gateway: &'a dyn ApprovalGateway,
    /// Which driver initiated this call: "mcp", "ipc", or "agent".
    pub source: &'static str,
    /// Opaque identifier of the caller (MCP client name, UI tab id, agent
    /// session id). Empty when unknown.
    pub client: String,
}

#[async_trait]
pub trait ToolHandler<Ctx: Send + Sync + 'static>: Send + Sync + 'static {
    /// Namespaced tool name, e.g. `"proxy.list_requests"`. Must be stable.
    fn name(&self) -> &'static str;
    /// One-line description shown to LLMs and listed in `tools/list`.
    fn description(&self) -> &'static str;
    fn tier(&self) -> Tier;

    type Args: DeserializeOwned + JsonSchema + Send + Sync;
    type Output: Serialize + JsonSchema + Send + Sync;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, Ctx>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError>;
}

/// Erased trait the registry stores; derived from any [`ToolHandler`] via the
/// blanket impl below.
#[async_trait]
pub trait DynTool<Ctx>: Send + Sync + 'static {
    fn info(&self) -> ToolInfo;
    async fn call_json(
        &self,
        ctx: &ToolCtx<'_, Ctx>,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, ToolError>;
}

#[async_trait]
impl<Ctx, T> DynTool<Ctx> for T
where
    Ctx: Send + Sync + 'static,
    T: ToolHandler<Ctx>,
{
    fn info(&self) -> ToolInfo {
        ToolInfo {
            name: self.name(),
            description: self.description(),
            tier: self.tier(),
            input_schema: schema_for!(T::Args),
            output_schema: schema_for!(T::Output),
        }
    }

    async fn call_json(
        &self,
        ctx: &ToolCtx<'_, Ctx>,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, ToolError> {
        let typed: T::Args = serde_json::from_value(args).map_err(ToolError::InvalidArgs)?;
        let out = self.call(ctx, typed).await?;
        serde_json::to_value(out).map_err(ToolError::InternalSerde)
    }
}

/// What the gateway is being asked to decide on.
#[derive(Clone, Debug)]
pub struct ApprovalRequest {
    /// Tool name. `String` not `&'static str` so drivers with only a runtime
    /// tool name (e.g. the agent) can construct one without leaking.
    pub tool: String,
    pub tier: Tier,
    pub source: &'static str,
    pub client: String,
    /// Pretty-printed args for display. Not used in logic.
    pub args_preview: String,
}

/// What came back.
#[derive(Clone, Debug)]
pub enum ApprovalResponse {
    Granted,
    Denied(String),
    /// The gateway accepted the request but the operator hasn't decided yet.
    Pending,
}

/// Decides whether a dispatched call runs.
#[async_trait]
pub trait ApprovalGateway: Send + Sync {
    async fn request(&self, req: ApprovalRequest) -> ApprovalResponse;
}

/// Grants every call. Used in tests and the headless CLI binary.
pub struct AutoAllowGateway;

#[async_trait]
impl ApprovalGateway for AutoAllowGateway {
    async fn request(&self, _req: ApprovalRequest) -> ApprovalResponse {
        ApprovalResponse::Granted
    }
}

pub type ArcGateway = Arc<dyn ApprovalGateway>;
