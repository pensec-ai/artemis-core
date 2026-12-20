// Per the rmcp docs: anything the harness user should *see* becomes
// `Ok(CallToolResult::error(text))`; only protocol-level problems become
// `Err(ErrorData)`, whose message the client may render opaquely.

use artemis_capability_bus::ToolError;
use rmcp::model::{CallToolResult, ContentBlock, ErrorCode};
use rmcp::ErrorData as McpError;

pub(crate) fn tool_error_to_mcp(err: ToolError) -> Result<CallToolResult, McpError> {
    match err {
        ToolError::NotFound(name) => Err(McpError::new(
            ErrorCode::METHOD_NOT_FOUND,
            format!("unknown tool: {name}"),
            None,
        )),
        ToolError::InvalidArgs(e) => Err(McpError::invalid_params(e.to_string(), None)),
        ToolError::RequiresApproval => Ok(CallToolResult::error(vec![ContentBlock::text(
            "pending operator approval; retry later".to_string(),
        )])),
        ToolError::Denied(why) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
            "denied: {why}"
        ))])),
        ToolError::InternalSerde(e) => Err(McpError::internal_error(
            format!("tool output could not be serialised: {e}"),
            None,
        )),
        ToolError::Internal(msg) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
            "tool failed: {msg}"
        ))])),
    }
}
