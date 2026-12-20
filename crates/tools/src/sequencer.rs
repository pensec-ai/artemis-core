//! `sequencer.*` tools — token randomness analysis (pure compute) and the
//! cross-tool "collect from an Intruder extract column" loop.
//!
//! Mirrors the `sequencer_analyze` / `sequencer_collect_from_intruder` Tauri
//! commands.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_core::SessionId;
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::deps::AppDeps;

// ---------------------------------------------------------------------------
// sequencer.analyze
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SequencerAnalyzeArgs {
    /// Tokens to analyse, each base64-encoded. Empty entries are dropped.
    pub tokens_b64: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SequencerAnalyzeOut {
    /// The full `SequencerSession` (entropy + FIPS battery + verdict), as JSON.
    pub session: serde_json::Value,
}

pub struct SequencerAnalyze;

#[async_trait]
impl ToolHandler<AppDeps> for SequencerAnalyze {
    fn name(&self) -> &'static str {
        "sequencer.analyze"
    }
    fn description(&self) -> &'static str {
        "Run the randomness battery (entropy + FIPS tests + verdict) over a set of session/CSRF tokens."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = SequencerAnalyzeArgs;
    type Output = SequencerAnalyzeOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let tokens: Vec<Bytes> = args
            .tokens_b64
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| {
                b64.decode(s.as_bytes())
                    .map(Bytes::from)
                    .map_err(|e| ToolError::internal(format!("token base64 decode: {e}")))
            })
            .collect::<Result<_, _>>()?;
        let session = artemis_sequencer::analyze(&tokens)
            .map_err(|e| ToolError::internal(format!("sequencer.analyze: {e}")))?;
        Ok(SequencerAnalyzeOut {
            session: serde_json::to_value(session)
                .map_err(|e| ToolError::internal(format!("serialise session: {e}")))?,
        })
    }
}

// ---------------------------------------------------------------------------
// sequencer.collect_from_intruder
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SequencerCollectArgs {
    pub attack_id: String,
    /// Name of one of the attack's extract columns. Empty cells are dropped.
    pub extract: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SequencerCollectOut {
    /// The non-empty extracted values, in row order.
    pub tokens: Vec<String>,
    /// Analysis of those tokens, or `null` when there are too few bits.
    pub session: Option<serde_json::Value>,
}

pub struct SequencerCollectFromIntruder;

#[async_trait]
impl ToolHandler<AppDeps> for SequencerCollectFromIntruder {
    fn name(&self) -> &'static str {
        "sequencer.collect_from_intruder"
    }
    fn description(&self) -> &'static str {
        "Pull a named extract column from a finished Intruder attack and run the randomness battery over it."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = SequencerCollectArgs;
    type Output = SequencerCollectOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let uuid = Uuid::parse_str(&args.attack_id)
            .map_err(|e| ToolError::internal(format!("bad attack_id: {e}")))?;
        let attack = ctx
            .state
            .intruder
            .get(SessionId(uuid))
            .ok_or_else(|| ToolError::internal(format!("unknown attack {}", args.attack_id)))?;
        let idx = attack
            .extracted_columns
            .iter()
            .position(|n| n == &args.extract)
            .ok_or_else(|| {
                ToolError::internal(format!("attack has no extract column {:?}", args.extract))
            })?;
        let tokens: Vec<String> = attack
            .results_page(0, 1_000_000)
            .into_iter()
            .filter_map(|r| r.extracted.get(idx).cloned().flatten())
            .collect();
        // Best-effort analysis; too-few-bits is not an error here — the
        // caller still gets the collected tokens back.
        let token_bytes: Vec<Bytes> = tokens
            .iter()
            .map(|s| Bytes::from(s.clone().into_bytes()))
            .collect();
        let session = match artemis_sequencer::analyze(&token_bytes) {
            Ok(s) => Some(
                serde_json::to_value(s)
                    .map_err(|e| ToolError::internal(format!("serialise session: {e}")))?,
            ),
            Err(_) => None,
        };
        Ok(SequencerCollectOut { tokens, session })
    }
}
