use std::sync::Arc;
use std::time::Instant;

use artemis_audit::{AuditRecord, AuditWriter, Outcome};
use artemis_capability_bus::{ArcGateway, ToolError, ToolRegistry};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::io::stdio;
use rmcp::ServerHandler;
use rmcp::{ErrorData as McpError, ServiceExt};

use crate::error_map::tool_error_to_mcp;

/// `rmcp::ServerHandler` that proxies the Artemis capability bus. Hand-rolled
/// instead of the `#[tool_router]` macro so the tool catalogue stays dynamic.
pub struct BusAdapter<Ctx: Send + Sync + 'static> {
    pub registry: Arc<ToolRegistry<Ctx>>,
    pub deps: Arc<Ctx>,
    pub gateway: ArcGateway,
    pub audit: AuditWriter,
    /// Defaults to "mcp"; a host can override it to tag audit rows.
    pub source_tag: &'static str,
}

impl<Ctx: Send + Sync + 'static> BusAdapter<Ctx> {
    pub fn new(
        registry: Arc<ToolRegistry<Ctx>>,
        deps: Arc<Ctx>,
        gateway: ArcGateway,
        audit: AuditWriter,
    ) -> Self {
        Self {
            registry,
            deps,
            gateway,
            audit,
            source_tag: "mcp",
        }
    }

    fn client_tag(&self, ctx: &RequestContext<RoleServer>) -> String {
        // Prefer the peer-info name/version when the client has initialised.
        if let Some(info) = ctx.peer.peer_info() {
            let impl_: &Implementation = &info.client_info;
            return if impl_.version.is_empty() {
                impl_.name.clone()
            } else {
                format!("{}/{}", impl_.name, impl_.version)
            };
        }
        String::new()
    }
}

impl<Ctx: Send + Sync + 'static> ServerHandler for BusAdapter<Ctx> {
    // rmcp's ServerConfig / Implementation / Tool / ListToolsResult are all
    // #[non_exhaustive] with no builders exposed, so we cannot use struct
    // expressions. Default + field reassign is the only way, so silence
    // clippy's usual steer away from the pattern.
    #[allow(clippy::field_reassign_with_default)]
    fn get_info(&self) -> ServerConfig {
        let mut server_info = Implementation::default();
        server_info.name = "artemis".to_string();
        server_info.title = Some("Artemis".to_string());
        server_info.version = env!("CARGO_PKG_VERSION").to_string();
        server_info.description = Some(
            "Artemis MCP server: proxy / repeater / intruder / decoder / comparer tools."
                .to_string(),
        );

        let mut cfg = ServerConfig::default();
        cfg.capabilities = ServerCapabilities::builder().enable_tools().build();
        cfg.server_info = server_info;
        cfg
    }

    #[allow(clippy::field_reassign_with_default)]
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools: Vec<Tool> = self
            .registry
            .list()
            .into_iter()
            .map(|info| {
                let mut tool = Tool::default();
                tool.name = info.name.into();
                tool.description = Some(info.description.into());
                tool.input_schema = Arc::new(info_schema_to_json_object(&info.input_schema));
                // MCP requires an output schema (and structured content) to
                // be an object. Dynamic tools — plugin tools return arbitrary
                // JSON — publish no output schema rather than an invalid one.
                let output = info_schema_to_json_object(&info.output_schema);
                if output.get("type").and_then(|t| t.as_str()) == Some("object") {
                    tool.output_schema = Some(Arc::new(output));
                }
                tool
            })
            .collect();
        let mut res = ListToolsResult::default();
        res.tools = tools;
        Ok(res)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.into_owned();
        let args_json: serde_json::Value = match request.arguments {
            Some(obj) => serde_json::Value::Object(obj),
            None => serde_json::Value::Object(serde_json::Map::new()),
        };
        let client = self.client_tag(&context);
        let started = Instant::now();
        let run = self.registry.dispatch(
            &name,
            args_json.clone(),
            &self.deps,
            self.gateway.as_ref(),
            self.source_tag,
            &client,
        );
        // rmcp only signals a cancelled call or closed session. Dropping the
        // dispatch withdraws an open approval, so the tool cannot run later.
        let dispatched = tokio::select! {
            biased;
            _ = context.ct.cancelled() => Err(ToolError::denied("cancelled by the client")),
            out = run => out,
        };
        let duration_ms = started.elapsed().as_millis() as u64;

        let (result, outcome, detail) = match dispatched {
            Ok(value) => {
                // Pretty-print: harnesses show this to the model verbatim.
                let text =
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                let mut out = CallToolResult::success(vec![ContentBlock::text(text)]);
                // Structured content must be a JSON object per MCP; a scalar or
                // array result (e.g. a plugin tool returning a string) is
                // delivered as text only.
                if value.is_object() {
                    out.structured_content = Some(value);
                }
                (Ok(out), Outcome::Ok, None)
            }
            Err(e) => {
                let outcome = outcome_for(&e);
                let detail = Some(e.to_string());
                (tool_error_to_mcp(e), outcome, detail)
            }
        };

        // Audit happens whether the call succeeded or failed. The record
        // digests the args rather than storing them, so secrets in payloads
        // don't land on disk.
        let rec = AuditRecord::new(
            self.source_tag,
            client,
            &name,
            &args_json,
            outcome,
            duration_ms,
            detail,
        );
        if let Err(e) = self.audit.append(&rec).await {
            tracing::warn!(error = %e, "failed to append audit record");
        }

        result.map(CallToolResponse::Complete)
    }
}

fn outcome_for(e: &ToolError) -> Outcome {
    match e {
        ToolError::NotFound(_) => Outcome::NotFound,
        ToolError::InvalidArgs(_) => Outcome::InvalidArgs,
        ToolError::Denied(_) => Outcome::Denied,
        ToolError::RequiresApproval => Outcome::RequiresApproval,
        ToolError::InternalSerde(_) | ToolError::Internal(_) => Outcome::Internal,
    }
}

/// Convert a `schemars::Schema` to the owned `JsonObject` rmcp wants. Falls
/// back to `{}` rather than panicking so every tool stays listable.
fn info_schema_to_json_object(schema: &schemars::Schema) -> JsonObject {
    match serde_json::to_value(schema) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => JsonObject::new(),
    }
}

/// Run the adapter over the harness's stdio, blocking until the harness closes
/// the pipe or the server errors.
pub async fn run_stdio<Ctx: Send + Sync + 'static>(adapter: BusAdapter<Ctx>) -> anyhow::Result<()> {
    let (reader, writer) = stdio();
    let service = adapter.serve((reader, writer)).await?;
    service.waiting().await?;
    Ok(())
}
