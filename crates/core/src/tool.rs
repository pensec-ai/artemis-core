use crate::error::ToolError;
use crate::id::SessionId;
use serde::{Deserialize, Serialize};

pub type ToolResult<T> = Result<T, ToolError>;

/// Origin of a request/event passing through the Capability Bus. Every outbound
/// request is tagged; plugins observe the tag so they know it's Repeater traffic
/// and not proxy traffic (prevents reentrancy/tagging hazards).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolSource {
    Proxy,
    Repeater { session: SessionId },
    Intruder { session: SessionId },
    Scanner { session: SessionId },
    Crawler { session: SessionId },
    Agent { session: SessionId },
    Plugin { id: String },
    Headless,
}

#[derive(Debug, Default)]
pub struct ToolRegistry {}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}
