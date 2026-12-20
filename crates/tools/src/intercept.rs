//! `intercept.*` tools — programmatic access to the request/response and
//! per-frame WebSocket interception queue, plus the intercept rule table.
//!
//! Every tool operates on the SHARED `Arc<Interceptor>` held on [`AppDeps`], so
//! a bus edit and a GUI edit converge on the same pending queue + rule list.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_core::ExchangeId;
use artemis_history::InterceptRuleRow;
use artemis_proxy::{InterceptRule, InterceptRuleAction, RuleDirection};
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::deps::AppDeps;

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn parse_exchange_id(s: &str) -> Result<ExchangeId, ToolError> {
    Uuid::parse_str(s)
        .map(ExchangeId)
        .map_err(|e| ToolError::internal(format!("bad exchange id {s:?}: {e}")))
}

/// Start line and headers (without the blank line), and the body.
fn split_head(raw: &[u8]) -> (&[u8], &[u8]) {
    match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => (&raw[..p], &raw[p + 4..]),
        None => (raw, &[]),
    }
}

// Intercept-rule <-> persisted-row converters (mirrors ipc::lib's private
// helpers, replicated here because that crate can't be depended on).

fn action_to_str(a: InterceptRuleAction) -> &'static str {
    match a {
        InterceptRuleAction::Intercept => "intercept",
        InterceptRuleAction::Forward => "forward",
        InterceptRuleAction::Drop => "drop",
    }
}

fn parse_action(s: &str) -> InterceptRuleAction {
    match s {
        "forward" => InterceptRuleAction::Forward,
        "drop" => InterceptRuleAction::Drop,
        _ => InterceptRuleAction::Intercept,
    }
}

fn direction_str(d: RuleDirection) -> &'static str {
    match d {
        RuleDirection::Request => "request",
        RuleDirection::Response => "response",
        RuleDirection::Both => "both",
    }
}

fn intercept_rule_to_row(r: &InterceptRule) -> InterceptRuleRow {
    InterceptRuleRow {
        action: action_to_str(r.action).into(),
        method: r.method.clone(),
        host_contains: r.host_contains.clone(),
        path_contains: r.path_contains.clone(),
        direction: direction_str(r.direction).into(),
        status_min: r.status_min,
        status_max: r.status_max,
    }
}

// ---------------------------------------------------------------------------
// intercept.set_enabled
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptSetEnabledArgs {
    pub enabled: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptStatusOut {
    pub enabled: bool,
    pub pending: usize,
}

pub struct InterceptSetEnabled;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptSetEnabled {
    fn name(&self) -> &'static str {
        "intercept.set_enabled"
    }
    fn description(&self) -> &'static str {
        "Turn request/response interception on or off. Turning it off auto-forwards every currently-paused item."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = InterceptSetEnabledArgs;
    type Output = InterceptStatusOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        ctx.state.interceptor.set_enabled(args.enabled);
        Ok(InterceptStatusOut {
            enabled: ctx.state.interceptor.is_enabled(),
            pending: ctx.state.interceptor.list().len(),
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.list
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptListArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptItemIO {
    pub id: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub tls: bool,
    pub size: u64,
    /// `"request"` or `"response"`.
    pub direction: String,
    /// Status code, only present for response-direction items.
    pub status: Option<u16>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptListOut {
    pub items: Vec<InterceptItemIO>,
    pub enabled: bool,
}

pub struct InterceptList;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptList {
    fn name(&self) -> &'static str {
        "intercept.list"
    }
    fn description(&self) -> &'static str {
        "List the request/response items currently paused in the interception queue."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = InterceptListArgs;
    type Output = InterceptListOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let items = ctx
            .state
            .interceptor
            .list()
            .into_iter()
            .map(|s| InterceptItemIO {
                id: s.id,
                method: s.method,
                scheme: s.scheme,
                host: s.host,
                port: s.port,
                path: s.path,
                tls: s.tls,
                size: s.size,
                direction: s.direction,
                status: s.status,
            })
            .collect();
        Ok(InterceptListOut {
            items,
            enabled: ctx.state.interceptor.is_enabled(),
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.get
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptGetArgs {
    pub id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptGetOut {
    /// The paused message (start line, headers, body), base64-encoded.
    /// Compressed or chunked responses are decoded, with headers to match.
    pub raw_b64: String,
    /// Start line and headers as text.
    pub head: String,
    pub size: u64,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    /// `"request"` or `"response"`.
    pub direction: String,
    pub status: Option<u16>,
}

pub struct InterceptGet;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptGet {
    fn name(&self) -> &'static str {
        "intercept.get"
    }
    fn description(&self) -> &'static str {
        "Fetch one paused interception item in full, for editing before forwarding. Compressed responses are decoded."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = InterceptGetArgs;
    type Output = InterceptGetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let eid = parse_exchange_id(&args.id)?;
        let interceptor = &ctx.state.interceptor;
        let missing = || ToolError::internal(format!("no such pending item {}", args.id));
        let raw = interceptor.editable(eid).ok_or_else(missing)?;
        let item = interceptor
            .list()
            .into_iter()
            .find(|p| p.id == eid.to_string())
            .ok_or_else(missing)?;
        Ok(InterceptGetOut {
            raw_b64: b64().encode(&raw),
            head: String::from_utf8_lossy(split_head(&raw).0).into_owned(),
            size: item.size,
            host: item.host,
            port: item.port,
            scheme: item.scheme,
            direction: item.direction,
            status: item.status,
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.forward
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptForwardArgs {
    pub id: String,
    /// Edited raw bytes to forward instead of the original, base64-encoded.
    /// Omit (or empty) to forward the item unchanged.
    #[serde(default)]
    pub raw_b64: Option<String>,
    /// Edited start line and headers, as text. The original body is kept
    /// exactly. Use instead of `raw_b64` when only the headers change.
    #[serde(default)]
    pub head: Option<String>,
    /// Set Content-Length to the edited body's size. Default true; turn off
    /// only to test the header itself. Responses are always corrected.
    #[serde(default = "default_true")]
    pub auto_content_length: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptForwardOut {
    pub forwarded: bool,
    /// Whether an edited payload replaced the original.
    pub edited: bool,
}

pub struct InterceptForward;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptForward {
    fn name(&self) -> &'static str {
        "intercept.forward"
    }
    fn description(&self) -> &'static str {
        "Release a paused request/response upstream, optionally replacing the whole message (raw_b64) or only its start line and headers (head)."
    }
    fn tier(&self) -> Tier {
        // Releasing a paused exchange (and especially editing it before
        // release) affects outbound traffic; Medium is the baseline, an edit
        // is the higher-risk path the operator should be aware of.
        Tier::Medium
    }
    type Args = InterceptForwardArgs;
    type Output = InterceptForwardOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let eid = parse_exchange_id(&args.id)?;
        let raw_b64 = args.raw_b64.filter(|s| !s.is_empty());
        let head = args.head.filter(|s| !s.trim().is_empty());
        let edit = match (raw_b64, head) {
            (Some(_), Some(_)) => {
                return Err(ToolError::internal("pass either raw_b64 or head, not both"))
            }
            (Some(s), None) => Some(
                b64()
                    .decode(s.as_bytes())
                    .map_err(|e| ToolError::internal(format!("raw_b64 decode: {e}")))?,
            ),
            (None, Some(head)) => {
                let original = ctx.state.interceptor.editable(eid).ok_or_else(|| {
                    ToolError::internal(format!("no such pending item {}", args.id))
                })?;
                let mut raw = head.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
                let crlf = raw.contains(&b'\r');
                raw.extend_from_slice(if crlf { &b"\r\n\r\n"[..] } else { b"\n\n" });
                raw.extend_from_slice(split_head(&original).1);
                Some(raw)
            }
            (None, None) => None,
        };
        let edited_payload =
            edit.map(|raw| artemis_proxy::prepare_edit(&raw, args.auto_content_length));
        let edited = edited_payload.is_some();
        ctx.state
            .interceptor
            .forward(eid, edited_payload)
            .map_err(|e| ToolError::internal(format!("intercept.forward: {e}")))?;
        Ok(InterceptForwardOut {
            forwarded: true,
            edited,
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.drop
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptDropArgs {
    pub id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptDropOut {
    pub dropped: bool,
}

pub struct InterceptDrop;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptDrop {
    fn name(&self) -> &'static str {
        "intercept.drop"
    }
    fn description(&self) -> &'static str {
        "Drop a paused request/response (synthesise an error to the client; never contact upstream)."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = InterceptDropArgs;
    type Output = InterceptDropOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let eid = parse_exchange_id(&args.id)?;
        ctx.state
            .interceptor
            .drop_pending(eid)
            .map_err(|e| ToolError::internal(format!("intercept.drop: {e}")))?;
        Ok(InterceptDropOut { dropped: true })
    }
}

// ---------------------------------------------------------------------------
// intercept.rules_get
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptRulesGetArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptRulesConfigOut {
    /// `"intercept"`, `"forward"`, or `"drop"`.
    pub default_action: String,
    /// The intercept rule rows, as JSON objects (see `InterceptRule`).
    pub rules: Vec<serde_json::Value>,
}

pub struct InterceptRulesGet;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptRulesGet {
    fn name(&self) -> &'static str {
        "intercept.rules_get"
    }
    fn description(&self) -> &'static str {
        "Read the intercept rule table and the default action applied when no rule matches."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = InterceptRulesGetArgs;
    type Output = InterceptRulesConfigOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rules = ctx
            .state
            .interceptor
            .rules()
            .iter()
            .map(|r| serde_json::to_value(r).unwrap_or(serde_json::Value::Null))
            .collect();
        Ok(InterceptRulesConfigOut {
            default_action: action_to_str(ctx.state.interceptor.default_action()).to_string(),
            rules,
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.rules_set
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptRulesSetArgs {
    /// New default action (`"intercept"`/`"forward"`/`"drop"`); omit to keep.
    #[serde(default)]
    pub default_action: Option<String>,
    /// Full replacement rule list. Each entry deserialises into an
    /// `InterceptRule` (`action` + optional `method`/`host_contains`/
    /// `path_contains`/`direction`/`status_min`/`status_max`).
    pub rules: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptRulesSetOut {
    pub count: usize,
    pub default_action: String,
}

pub struct InterceptRulesSet;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptRulesSet {
    fn name(&self) -> &'static str {
        "intercept.rules_set"
    }
    fn description(&self) -> &'static str {
        "Replace the intercept rule table (and optionally the default action). Persisted to SQLite."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = InterceptRulesSetArgs;
    type Output = InterceptRulesSetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rules: Vec<InterceptRule> = args
            .rules
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .map_err(|e| ToolError::internal(format!("bad intercept rule: {e}")))?;
        ctx.state.interceptor.set_rules(rules.clone());
        let rows: Vec<_> = rules.iter().map(intercept_rule_to_row).collect();
        ctx.state
            .history
            .save_intercept_rules(&rows)
            .map_err(|e| ToolError::internal(format!("persist intercept rules: {e}")))?;
        if let Some(da) = args.default_action.as_deref() {
            let action = parse_action(da);
            ctx.state.interceptor.set_default_action(action);
            ctx.state
                .history
                .save_intercept_default(action_to_str(action))
                .map_err(|e| ToolError::internal(format!("persist default action: {e}")))?;
        }
        Ok(InterceptRulesSetOut {
            count: rows.len(),
            default_action: action_to_str(ctx.state.interceptor.default_action()).to_string(),
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.ws_set_enabled
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptWsSetEnabledArgs {
    pub enabled: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptWsEnabledOut {
    pub enabled: bool,
}

pub struct InterceptWsSetEnabled;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptWsSetEnabled {
    fn name(&self) -> &'static str {
        "intercept.ws_set_enabled"
    }
    fn description(&self) -> &'static str {
        "Turn per-frame WebSocket interception on or off."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = InterceptWsSetEnabledArgs;
    type Output = InterceptWsEnabledOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        ctx.state.interceptor.set_ws_intercept_enabled(args.enabled);
        Ok(InterceptWsEnabledOut {
            enabled: ctx.state.interceptor.ws_intercept_enabled(),
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.ws_pending
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptWsPendingArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PendingWsFrameIO {
    pub exchange_id: String,
    pub seq: u64,
    pub direction: String,
    pub size: u64,
    pub preview: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptWsPendingOut {
    pub frames: Vec<PendingWsFrameIO>,
    pub enabled: bool,
}

pub struct InterceptWsPending;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptWsPending {
    fn name(&self) -> &'static str {
        "intercept.ws_pending"
    }
    fn description(&self) -> &'static str {
        "List WebSocket frames currently paused awaiting a forward/drop decision."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = InterceptWsPendingArgs;
    type Output = InterceptWsPendingOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let frames = ctx
            .state
            .interceptor
            .ws_pending_list()
            .into_iter()
            .map(|f| PendingWsFrameIO {
                exchange_id: f.exchange_id,
                seq: f.seq,
                direction: f.direction,
                size: f.size,
                preview: f.preview,
            })
            .collect();
        Ok(InterceptWsPendingOut {
            frames,
            enabled: ctx.state.interceptor.ws_intercept_enabled(),
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.ws_forward
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptWsForwardArgs {
    pub exchange_id: String,
    pub seq: u64,
    /// Edited frame payload, base64-encoded. Omit to forward unchanged.
    #[serde(default)]
    pub payload_b64: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptWsForwardOut {
    pub forwarded: bool,
    pub edited: bool,
}

pub struct InterceptWsForward;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptWsForward {
    fn name(&self) -> &'static str {
        "intercept.ws_forward"
    }
    fn description(&self) -> &'static str {
        "Release a paused WebSocket frame, optionally replacing its payload with edited bytes."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = InterceptWsForwardArgs;
    type Output = InterceptWsForwardOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let eid = parse_exchange_id(&args.exchange_id)?;
        let edited = match args.payload_b64 {
            Some(s) if !s.is_empty() => {
                Some(Bytes::from(b64().decode(s.as_bytes()).map_err(|e| {
                    ToolError::internal(format!("payload_b64 decode: {e}"))
                })?))
            }
            _ => None,
        };
        let did_edit = edited.is_some();
        ctx.state
            .interceptor
            .ws_forward(eid, args.seq, edited)
            .map_err(|e| ToolError::internal(format!("intercept.ws_forward: {e}")))?;
        Ok(InterceptWsForwardOut {
            forwarded: true,
            edited: did_edit,
        })
    }
}

// ---------------------------------------------------------------------------
// intercept.ws_drop
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InterceptWsDropArgs {
    pub exchange_id: String,
    pub seq: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InterceptWsDropOut {
    pub dropped: bool,
}

pub struct InterceptWsDrop;

#[async_trait]
impl ToolHandler<AppDeps> for InterceptWsDrop {
    fn name(&self) -> &'static str {
        "intercept.ws_drop"
    }
    fn description(&self) -> &'static str {
        "Drop a paused WebSocket frame instead of forwarding it."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = InterceptWsDropArgs;
    type Output = InterceptWsDropOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let eid = parse_exchange_id(&args.exchange_id)?;
        ctx.state
            .interceptor
            .ws_drop(eid, args.seq)
            .map_err(|e| ToolError::internal(format!("intercept.ws_drop: {e}")))?;
        Ok(InterceptWsDropOut { dropped: true })
    }
}
