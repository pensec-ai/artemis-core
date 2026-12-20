//! `repeater.send` — one-shot request replay through the shared SendEngine.
//!
//! Scheme/host/port + raw bytes in, status + raw response bytes out. The engine
//! is scope-gated inside `send`, so an out-of-scope target returns
//! `Denied("out of scope …")`.

use std::time::Duration;

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_core::{SessionId, ToolSource};
use artemis_sendengine::SendRequest;
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RepeaterSendArgs {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Full byte-exact request (start-line + CRLF headers + CRLFCRLF + body),
    /// base64-encoded. Base64 so arbitrary binary payloads survive JSON.
    pub raw_b64: String,
    /// Request timeout. Defaults to 30 s.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RepeaterSendOut {
    pub status: u16,
    pub latency_ms: u32,
    /// Base64-encoded raw response (status line + headers + body).
    pub raw_b64: String,
}

pub struct RepeaterSend;

#[async_trait]
impl ToolHandler<AppDeps> for RepeaterSend {
    fn name(&self) -> &'static str {
        "repeater.send"
    }
    fn description(&self) -> &'static str {
        "Replay a raw HTTP request against the given target. Scope-gated: out-of-scope targets are refused by the egress point."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = RepeaterSendArgs;
    type Output = RepeaterSendOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let raw = b64
            .decode(args.raw_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("raw_b64 decode: {e}")))?;
        let req = SendRequest {
            scheme: args.scheme,
            host: args.host,
            port: args.port,
            raw: Bytes::from(raw),
            timeout: Duration::from_millis(args.timeout_ms.unwrap_or(30_000)),
            source: ToolSource::Repeater {
                session: SessionId::new(),
            },
            session_rule: None,
        };
        let resp = ctx.state.send_engine.send(req).await.map_err(|e| {
            let msg = e.to_string();
            // The engine's scope-gate returns `anyhow!("out of scope: …")`
            // — surface it as Denied so a harness sees the semantic
            // meaning rather than a flat Internal.
            if msg.starts_with("out of scope") {
                ToolError::denied(msg)
            } else {
                ToolError::internal(msg)
            }
        })?;
        Ok(RepeaterSendOut {
            status: resp.status,
            latency_ms: resp.latency_ms,
            raw_b64: b64.encode(&resp.raw),
        })
    }
}

// ---------------------------------------------------------------------------
// repeater.from_exchange — seed a repeater-style request from captured history
// ---------------------------------------------------------------------------

/// Convenience that reads a captured exchange and returns everything
/// `repeater.send` needs to replay it. Mirrors the GUI "send to repeater"
/// affordance without creating a UI tab.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RepeaterFromExchangeArgs {
    pub exchange_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RepeaterFromExchangeOut {
    /// Raw request bytes, base64-encoded — feed straight into `repeater.send`.
    pub raw_b64: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

pub struct RepeaterFromExchange;

#[async_trait]
impl ToolHandler<AppDeps> for RepeaterFromExchange {
    fn name(&self) -> &'static str {
        "repeater.from_exchange"
    }
    fn description(&self) -> &'static str {
        "Load a captured exchange's request + target so it can be replayed/edited via repeater.send."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = RepeaterFromExchangeArgs;
    type Output = RepeaterFromExchangeOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let summary = ctx
            .state
            .history
            .get_summary(&args.exchange_id)
            .map_err(|e| ToolError::internal(format!("repeater.from_exchange: {e}")))?
            .ok_or_else(|| {
                ToolError::internal(format!("no exchange with id {}", args.exchange_id))
            })?;
        let raw = ctx
            .state
            .history
            .get_request(&args.exchange_id)
            .map_err(|e| ToolError::internal(format!("repeater.from_exchange: {e}")))?
            .ok_or_else(|| {
                ToolError::internal(format!("no request bytes for {}", args.exchange_id))
            })?;
        Ok(RepeaterFromExchangeOut {
            raw_b64: b64.encode(&raw),
            scheme: summary.scheme,
            host: summary.host,
            port: summary.port,
        })
    }
}
