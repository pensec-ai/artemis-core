//! `intruder.launch` + `intruder.get_results`.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_core::SessionId;
use artemis_intruder::{
    attack::{launch_from_tool, AttackConfig, LaunchError},
    AttackState, AttackType, IntruderRow,
};
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::deps::AppDeps;

// ---------------------------------------------------------------------------
// intruder.launch
// ---------------------------------------------------------------------------

/// Payload set wire-form. Mirrors `artemis_intruder::PayloadSet` without
/// forcing the harness to encode the tagged-enum form by hand.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadSetIO {
    List {
        values: Vec<String>,
    },
    NumericRange {
        start: i64,
        end: i64,
        #[serde(default = "default_step")]
        step: i64,
        #[serde(default)]
        format: String,
    },
}

fn default_step() -> i64 {
    1
}

impl From<PayloadSetIO> for artemis_intruder::PayloadSet {
    fn from(p: PayloadSetIO) -> Self {
        match p {
            PayloadSetIO::List { values } => artemis_intruder::PayloadSet::List { values },
            PayloadSetIO::NumericRange {
                start,
                end,
                step,
                format,
            } => artemis_intruder::PayloadSet::NumericRange {
                start,
                end,
                step,
                format,
            },
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IntruderLaunchArgs {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Raw template, base64-encoded. Payload positions are marked with
    /// `§...§` per Burp convention (see `artemis-intruder` for the
    /// grammar).
    pub raw_template_b64: String,
    /// `"sniper"`, `"battering_ram"`, `"pitchfork"`, or `"cluster_bomb"`.
    pub attack_type: String,
    pub payload_sets: Vec<PayloadSetIO>,
    #[serde(default)]
    pub concurrency: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Rewrite Content-Length to match the post-substitution body length.
    /// Defaults to true.
    #[serde(default = "default_true")]
    pub auto_content_length: bool,
    /// Payload-processor pipeline (JSON objects deserialised into
    /// `ProcessorConfig`). Default-empty so existing callers are unaffected.
    #[serde(default)]
    pub processor_configs: Vec<serde_json::Value>,
    /// Grep match + extract config (JSON object → `GrepConfig`). `None` = no
    /// grep work.
    #[serde(default)]
    pub grep_config: Option<serde_json::Value>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct IntruderLaunchOut {
    pub attack_id: String,
    /// Total request count the odometer will walk, when it's finite.
    pub estimate: Option<u64>,
}

pub struct IntruderLaunch;

#[async_trait]
impl ToolHandler<AppDeps> for IntruderLaunch {
    fn name(&self) -> &'static str {
        "intruder.launch"
    }
    fn description(&self) -> &'static str {
        "Kick off an Intruder sweep. Returns the attack id and (if finite) the planned request count. Scope-gated at the egress point."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = IntruderLaunchArgs;
    type Output = IntruderLaunchOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let raw = b64
            .decode(args.raw_template_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("raw_template_b64: {e}")))?;
        let attack_type = match args.attack_type.as_str() {
            "sniper" => AttackType::Sniper,
            "battering_ram" => AttackType::BatteringRam,
            "pitchfork" => AttackType::Pitchfork,
            "cluster_bomb" => AttackType::ClusterBomb,
            other => return Err(ToolError::internal(format!("bad attack_type: {other}"))),
        };
        let processor_configs = args
            .processor_configs
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ToolError::internal(format!("bad processor_config: {e}")))?;
        let grep_config = match args.grep_config {
            Some(v) => Some(
                serde_json::from_value(v)
                    .map_err(|e| ToolError::internal(format!("bad grep_config: {e}")))?,
            ),
            None => None,
        };
        let cfg = AttackConfig {
            scheme: args.scheme,
            host: args.host,
            port: args.port,
            raw_template: Bytes::from(raw),
            opaque_body: Bytes::new(),
            attack_type,
            payload_sets: args.payload_sets.into_iter().map(Into::into).collect(),
            concurrency: args.concurrency,
            timeout_ms: args.timeout_ms,
            auto_content_length: args.auto_content_length,
            processor_configs,
            grep_config,
        };
        let (id, estimate) = launch_from_tool(
            ctx.state.intruder.clone(),
            ctx.state.send_engine.clone(),
            cfg,
        )
        .map_err(|e: LaunchError| ToolError::internal(format!("launch: {e}")))?;
        Ok(IntruderLaunchOut {
            attack_id: id.to_string(),
            estimate,
        })
    }
}

// ---------------------------------------------------------------------------
// intruder.get_results
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IntruderGetResultsArgs {
    pub attack_id: String,
    /// Skip the first N rows (simple offset pagination).
    #[serde(default)]
    pub offset: Option<u64>,
    /// Max rows to return.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct IntruderRowIO {
    /// 1-indexed sequence number inside the attack.
    pub seq: u64,
    /// Short display of the payloads substituted into this request.
    pub payload_preview: String,
    /// HTTP status code; `0` when the request never produced one
    /// (connect / TLS / timeout).
    pub status: u16,
    pub response_length: u64,
    pub latency_ms: u32,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct IntruderGetResultsOut {
    /// `"running" | "done" | "cancelled" | "failed"`.
    pub state: String,
    /// Requests sent so far.
    pub sent: u64,
    /// Planned total request count, when finite.
    pub total: Option<u64>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub rows: Vec<IntruderRowIO>,
}

pub struct IntruderGetResults;

#[async_trait]
impl ToolHandler<AppDeps> for IntruderGetResults {
    fn name(&self) -> &'static str {
        "intruder.get_results"
    }
    fn description(&self) -> &'static str {
        "Fetch rows and progress for a running or finished Intruder attack."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = IntruderGetResultsArgs;
    type Output = IntruderGetResultsOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let uuid = Uuid::parse_str(&args.attack_id)
            .map_err(|e| ToolError::internal(format!("bad attack_id: {e}")))?;
        let id = SessionId(uuid);
        let attack = ctx
            .state
            .intruder
            .get(id)
            .ok_or_else(|| ToolError::internal(format!("unknown attack {}", args.attack_id)))?;
        let snapshot = attack.snapshot();
        let offset = args.offset.unwrap_or(0) as usize;
        let limit = args.limit.unwrap_or(100) as usize;
        let rows = attack
            .results_page(offset, limit)
            .iter()
            .map(row_to_io)
            .collect();
        Ok(IntruderGetResultsOut {
            state: state_str(snapshot.state).to_string(),
            sent: snapshot.sent,
            total: snapshot.total,
            elapsed_ms: snapshot.elapsed_ms,
            error: snapshot.error,
            rows,
        })
    }
}

fn row_to_io(r: &IntruderRow) -> IntruderRowIO {
    IntruderRowIO {
        seq: r.seq,
        payload_preview: r.payload_preview.clone(),
        status: r.status,
        response_length: r.response_length,
        latency_ms: r.latency_ms,
        error: r.error.clone(),
    }
}

fn state_str(s: AttackState) -> &'static str {
    match s {
        AttackState::Running => "running",
        AttackState::Done => "done",
        AttackState::Cancelled => "cancelled",
        AttackState::Failed => "failed",
    }
}

// ---------------------------------------------------------------------------
// intruder.cancel  (mirror intruder_cancel)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IntruderCancelArgs {
    pub attack_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct IntruderCancelOut {
    /// `true` when a running attack was signalled to stop.
    pub cancelled: bool,
}

pub struct IntruderCancel;

#[async_trait]
impl ToolHandler<AppDeps> for IntruderCancel {
    fn name(&self) -> &'static str {
        "intruder.cancel"
    }
    fn description(&self) -> &'static str {
        "Cancel a running Intruder attack by id."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = IntruderCancelArgs;
    type Output = IntruderCancelOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let uuid = Uuid::parse_str(&args.attack_id)
            .map_err(|e| ToolError::internal(format!("bad attack_id: {e}")))?;
        Ok(IntruderCancelOut {
            cancelled: ctx.state.intruder.cancel(SessionId(uuid)),
        })
    }
}

// ---------------------------------------------------------------------------
// intruder.test_processor  (mirror intruder_test_processor)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IntruderTestProcessorArgs {
    /// A single `ProcessorConfig` (JSON object) to run over the sample.
    pub config: serde_json::Value,
    /// Sample bytes, base64-encoded.
    pub sample_b64: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct IntruderTestProcessorOut {
    /// Processed bytes, base64-encoded. `None` when the processor skips the row.
    pub output_b64: Option<String>,
    /// Best-effort printable preview.
    pub printable_preview: String,
}

pub struct IntruderTestProcessor;

#[async_trait]
impl ToolHandler<AppDeps> for IntruderTestProcessor {
    fn name(&self) -> &'static str {
        "intruder.test_processor"
    }
    fn description(&self) -> &'static str {
        "Dry-run one payload processor over a sample byte string (no attack, no IO)."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = IntruderTestProcessorArgs;
    type Output = IntruderTestProcessorOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let config: artemis_intruder::ProcessorConfig = serde_json::from_value(args.config)
            .map_err(|e| ToolError::internal(format!("bad processor config: {e}")))?;
        let sample = b64
            .decode(args.sample_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("sample_b64 decode: {e}")))?;
        let result = artemis_intruder::test_processor(&config, &sample)
            .map_err(|e| ToolError::internal(format!("intruder.test_processor: {e}")))?;
        Ok(IntruderTestProcessorOut {
            output_b64: result.output.map(|b| b64.encode(&b)),
            printable_preview: result.printable_preview,
        })
    }
}
