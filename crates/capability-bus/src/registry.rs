use dashmap::DashMap;
use std::sync::Arc;

use crate::error::ToolError;
use crate::handler::{
    ApprovalGateway, ApprovalRequest, ApprovalResponse, DynTool, ToolCtx, ToolHandler, ToolInfo,
};

/// Registry of every tool exposed to a driver (MCP server, agent, Tauri).
pub struct ToolRegistry<Ctx: Send + Sync + 'static> {
    tools: DashMap<&'static str, Arc<dyn DynTool<Ctx>>>,
}

impl<Ctx: Send + Sync + 'static> Default for ToolRegistry<Ctx> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Ctx: Send + Sync + 'static> ToolRegistry<Ctx> {
    pub fn new() -> Self {
        Self {
            tools: DashMap::new(),
        }
    }

    /// Register a typed [`ToolHandler`]. Returns any previously-registered tool
    /// with that name, so callers can detect accidental shadowing.
    pub fn register<T>(&self, tool: T) -> Option<Arc<dyn DynTool<Ctx>>>
    where
        T: ToolHandler<Ctx>,
    {
        let erased: Arc<dyn DynTool<Ctx>> = Arc::new(tool);
        let name = erased.info().name;
        self.tools.insert(name, erased)
    }

    /// Register an already-erased [`DynTool`] directly, keyed on its
    /// `info().name`. The path plugin hosts use, since a plugin tool's args and
    /// output are dynamic JSON. Returns any previously-registered tool.
    pub fn register_dyn(&self, tool: Arc<dyn DynTool<Ctx>>) -> Option<Arc<dyn DynTool<Ctx>>> {
        let name = tool.info().name;
        self.tools.insert(name, tool)
    }

    /// Remove a tool by name (e.g. when unloading a plugin).
    pub fn remove(&self, name: &str) -> Option<Arc<dyn DynTool<Ctx>>> {
        self.tools.remove(name).map(|(_, v)| v)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// All tool metadata, in no particular order.
    pub fn list(&self) -> Vec<ToolInfo> {
        self.tools.iter().map(|e| e.value().info()).collect()
    }

    /// Dispatch a call by name: look up the handler, consult the gateway, then
    /// decode args, run the handler and re-encode output.
    ///
    /// Does NOT retry on `ApprovalResponse::Pending`; drivers that need to
    /// retry own their re-dispatch loop.
    pub async fn dispatch(
        &self,
        name: &str,
        args: serde_json::Value,
        state: &Ctx,
        gateway: &dyn ApprovalGateway,
        source: &'static str,
        client: &str,
    ) -> Result<serde_json::Value, ToolError> {
        let handler = self
            .tools
            .get(name)
            .ok_or_else(|| ToolError::NotFound(name.to_string()))?
            .clone();
        let info = handler.info();

        let args_preview = serde_json::to_string(&args).unwrap_or_default();
        let decision = gateway
            .request(ApprovalRequest {
                tool: info.name.to_string(),
                tier: info.tier,
                source,
                client: client.to_string(),
                args_preview,
            })
            .await;

        match decision {
            ApprovalResponse::Granted => {}
            ApprovalResponse::Denied(why) => return Err(ToolError::Denied(why)),
            ApprovalResponse::Pending => return Err(ToolError::RequiresApproval),
        }

        let ctx = ToolCtx {
            state,
            gateway,
            source,
            client: client.to_string(),
        };
        handler.call_json(&ctx, args).await
    }
}
