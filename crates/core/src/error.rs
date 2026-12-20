use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolErrorCode {
    InvalidArgument,
    NotFound,
    OutOfScope,
    PermissionDenied,
    RateLimited,
    Upstream,
    Timeout,
    Cancelled,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct ToolError {
    pub code: ToolErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ToolError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self {
            code: ToolErrorCode::InvalidArgument,
            message: msg.into(),
            retryable: false,
            details: None,
        }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            code: ToolErrorCode::NotFound,
            message: msg.into(),
            retryable: false,
            details: None,
        }
    }
    pub fn out_of_scope(msg: impl Into<String>) -> Self {
        Self {
            code: ToolErrorCode::OutOfScope,
            message: msg.into(),
            retryable: false,
            details: None,
        }
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            code: ToolErrorCode::Internal,
            message: msg.into(),
            retryable: true,
            details: None,
        }
    }
    pub fn upstream(msg: impl Into<String>) -> Self {
        Self {
            code: ToolErrorCode::Upstream,
            message: msg.into(),
            retryable: true,
            details: None,
        }
    }
}

impl From<std::io::Error> for ToolError {
    fn from(e: std::io::Error) -> Self {
        Self::upstream(format!("io: {e}"))
    }
}

impl From<anyhow::Error> for ToolError {
    fn from(e: anyhow::Error) -> Self {
        Self::internal(e.to_string())
    }
}
