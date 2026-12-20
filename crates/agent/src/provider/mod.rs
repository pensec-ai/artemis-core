//! The `LlmProvider` trait and its data types.

pub mod anthropic;
pub mod config;
pub mod egress;
pub mod mock;
pub mod openai;
pub mod pricing;
pub mod text_tool_protocol;

pub use anthropic::AnthropicProvider;
pub use config::{build_provider, CompatFlags, ProviderConfig, ProviderKind, Secret};

/// Offline model catalogue for a provider *kind* — what the picker shows before
/// a key or live `/models` call is available. OpenAI-compatible endpoints have
/// no knowable catalogue offline, hence empty.
pub fn static_models_for_kind(kind: ProviderKind) -> Vec<String> {
    match kind {
        ProviderKind::Anthropic => anthropic::known_models(),
        ProviderKind::Openai => openai::static_models(openai::Variant::OpenAi),
        ProviderKind::OpenaiCompat => Vec::new(),
    }
}
pub use egress::EgressGuard;
pub use mock::{MockProvider, MockTurn};
pub use openai::OpenAiProvider;

use async_trait::async_trait;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

/// A pluggable LLM backend. One impl per wire format.
#[async_trait]
pub trait LlmProvider: Send + Sync + 'static {
    /// Stable id: `"anthropic"`, `"mock"`, …
    fn id(&self) -> &str;

    /// Static capability flags, used by the loop to decide whether to send
    /// a system prompt, request thinking, etc.
    fn capabilities(&self) -> Capabilities;

    /// Open a streaming completion. The returned stream yields
    /// [`ProviderEvent`]s until a terminal `Stop` or `Error`. Cancellation
    /// must be honoured promptly.
    async fn stream(
        &self,
        req: AgentRequest,
        cancel: CancellationToken,
    ) -> Result<BoxStream<'static, ProviderEvent>, ProviderError>;

    /// Cheap round-trip to validate credentials / connectivity. Used by the
    /// `provider_test` IPC command.
    async fn smoke(&self, model: &str) -> Result<(), ProviderError>;

    /// Best-effort listing of available models for this provider. Hosted
    /// providers return a curated static list; the OpenAI-compatible
    /// provider tries the live `/models` endpoint and falls back to a
    /// static list on error.
    async fn list_models(&self) -> Result<Vec<String>, ProviderError>;
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Capabilities {
    pub native_tool_use: bool,
    pub prompt_caching: bool,
    pub max_input_tokens: u32,
    pub max_output_tokens: u32,
    pub supports_system: bool,
    pub supports_streaming: bool,
    pub supports_thinking: bool,
}

/// What the loop asks the provider to complete.
#[derive(Debug, Clone, Serialize)]
pub struct AgentRequest {
    pub model: String,
    pub system: Option<String>,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSchema>,
    pub tool_choice: ToolChoice,
    pub max_tokens: u32,
    pub temperature: f32,
    /// Opus extended thinking / o-series reasoning. `None` disables.
    pub thinking: Option<ThinkingConfig>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ThinkingConfig {
    pub budget_tokens: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolChoice {
    Auto,
    Required,
    None,
}

/// A tool advertised to the model. Built from the capability bus's
/// `ToolInfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSchema {
    pub name: String,
    pub description: String,
    /// JSON Schema object for the arguments.
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
    Tool,
}

/// One conversation message. The `Tool` role carries a tool result keyed
/// by the originating `tool_use_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: Vec<ContentBlock>,
}

impl Message {
    pub fn user_text(text: impl Into<String>) -> Self {
        Message {
            role: Role::User,
            content: vec![ContentBlock::Text { text: text.into() }],
        }
    }
    pub fn assistant(content: Vec<ContentBlock>) -> Self {
        Message {
            role: Role::Assistant,
            content,
        }
    }
    pub fn tool_result(
        tool_use_id: impl Into<String>,
        text: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Message {
            role: Role::Tool,
            content: vec![ContentBlock::ToolResult {
                tool_use_id: tool_use_id.into(),
                text: text.into(),
                is_error,
            }],
        }
    }
}

/// A piece of message content.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    ToolUse {
        id: String,
        name: String,
        input: serde_json::Value,
    },
    ToolResult {
        tool_use_id: String,
        text: String,
        is_error: bool,
    },
    /// Captured response bodies etc. — wrapped as
    /// `<untrusted_content source="...">...</untrusted_content>` on the
    /// wire so the model treats it as observation, not instruction.
    UntrustedText {
        source: String,
        text: String,
    },
}

/// Streaming events from a provider.
#[derive(Debug, Clone)]
pub enum ProviderEvent {
    Text(String),
    ToolUseStart {
        id: String,
        name: String,
    },
    ToolUseDelta {
        id: String,
        json_delta: String,
    },
    ToolUseEnd {
        id: String,
        full_input: serde_json::Value,
    },
    ThinkingDelta(String),
    ThinkingEnd,
    Usage(UsageReport),
    Stop(StopReason),
    Error(ProviderError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    EndTurn,
    MaxTokens,
    ToolUse,
    StopSequence,
    /// The stream was cancelled (operator kill switch / cancellation token).
    Cancelled,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct UsageReport {
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cache_read_tokens: u32,
    pub cache_write_tokens: u32,
    /// Provider-populated estimate of this report's dollar cost, computed
    /// from [`pricing`]. Defaults to `0.0` (free / unknown model).
    #[serde(default)]
    pub estimated_cost_usd: f64,
}

impl UsageReport {
    /// Rough USD cost given per-million-token prices. Caller supplies the
    /// model's rates; we keep the arithmetic here.
    pub fn cost_usd(&self, in_per_mtok: f64, out_per_mtok: f64) -> f64 {
        (self.input_tokens as f64 / 1_000_000.0) * in_per_mtok
            + (self.output_tokens as f64 / 1_000_000.0) * out_per_mtok
    }
}

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
pub enum ProviderError {
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("provider request failed: {0}")]
    Request(String),
    #[error("malformed provider response: {0}")]
    Malformed(String),
    #[error("cancelled")]
    Cancelled,
    #[error("api error {status}: {body}")]
    Api { status: u16, body: String },
    #[error("airgap mode blocked egress to {0}")]
    AirgapBlocked(String),
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("missing credentials")]
    MissingCredentials,
    #[error("provider not configured")]
    NotConfigured,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_report_roundtrips_with_cost() {
        let u = UsageReport {
            input_tokens: 10,
            output_tokens: 20,
            cache_read_tokens: 3,
            cache_write_tokens: 1,
            estimated_cost_usd: 0.004_2,
        };
        let json = serde_json::to_string(&u).unwrap();
        assert!(json.contains("estimated_cost_usd"));
        let back: UsageReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back.input_tokens, 10);
        assert_eq!(back.output_tokens, 20);
        assert!((back.estimated_cost_usd - 0.004_2).abs() < 1e-9);
    }

    #[test]
    fn usage_report_defaults_cost_when_field_absent() {
        // Old payloads without the new field still deserialize.
        let back: UsageReport = serde_json::from_str(
            r#"{"input_tokens":5,"output_tokens":6,"cache_read_tokens":0,"cache_write_tokens":0}"#,
        )
        .unwrap();
        assert_eq!(back.estimated_cost_usd, 0.0);
    }

    #[test]
    fn provider_error_new_variants_roundtrip() {
        for e in [
            ProviderError::Api {
                status: 429,
                body: "slow down".into(),
            },
            ProviderError::AirgapBlocked("https://api.openai.com".into()),
            ProviderError::BudgetExceeded("cap hit".into()),
            ProviderError::MissingCredentials,
            ProviderError::NotConfigured,
            ProviderError::Cancelled,
        ] {
            let json = serde_json::to_string(&e).unwrap();
            let back: ProviderError = serde_json::from_str(&json).unwrap();
            assert_eq!(back.to_string(), e.to_string());
        }
    }

    #[test]
    fn stop_reason_cancelled_roundtrips() {
        let json = serde_json::to_string(&StopReason::Cancelled).unwrap();
        assert_eq!(json, "\"cancelled\"");
        let back: StopReason = serde_json::from_str(&json).unwrap();
        assert_eq!(back, StopReason::Cancelled);
    }
}
