//! The in-app Copilot: an LLM agent that drives Artemis's tool catalogue
//! through the same `ToolRegistry<AppDeps>` and `ApprovalGateway` the MCP
//! adapter uses.

pub mod capability;
pub mod context;
pub mod provider;
pub mod run_loop;
pub mod session;
mod tool_output;

pub use capability::{AgentTier, ApprovalPolicy, CapabilitySet, Decision, Mode};
pub use provider::{
    build_provider, AgentRequest, AnthropicProvider, Capabilities, CompatFlags, ContentBlock,
    EgressGuard, LlmProvider, Message, MockProvider, OpenAiProvider, ProviderConfig, ProviderError,
    ProviderEvent, ProviderKind, Role, Secret, StopReason, ToolChoice, ToolSchema, UsageReport,
};
pub use run_loop::{AgentEvent, AgentRunner, TurnEndReason};
pub use session::{AgentSession, TokenBudget};
