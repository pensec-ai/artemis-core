use thiserror::Error;

/// Error envelope returned when a bus-dispatched tool call does not succeed.
#[derive(Debug, Error)]
pub enum ToolError {
    /// No tool with that name is registered.
    #[error("tool not found: {0}")]
    NotFound(String),

    /// The args JSON did not deserialise into the tool's `Args` type.
    #[error("invalid arguments: {0}")]
    InvalidArgs(#[source] serde_json::Error),

    /// The approval gateway refused the call before it ran.
    #[error("call denied: {0}")]
    Denied(String),

    /// A High-tier call is pending the operator's decision.
    #[error("call requires approval")]
    RequiresApproval,

    /// The handler produced output that failed to serialise.
    #[error("tool output could not be serialised: {0}")]
    InternalSerde(#[source] serde_json::Error),

    /// The handler itself returned an error.
    #[error("tool failed: {0}")]
    Internal(String),
}

impl ToolError {
    /// Shorthand for tool impls returning a free-text failure.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }

    /// Shorthand for the gateway returning a free-text denial.
    pub fn denied(msg: impl Into<String>) -> Self {
        Self::Denied(msg.into())
    }
}
