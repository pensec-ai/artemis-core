//! `proxy.*` tools: status, start, stop, list_requests, get_exchange.

use std::net::SocketAddr;
use std::str::FromStr;

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_history::ExchangeFilter;
use artemis_proxy::{ProxyConfig, ProxyServer};
use async_trait::async_trait;
use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

// ---------------------------------------------------------------------------
// proxy.status
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyStatusArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyStatusOut {
    pub running: bool,
    /// `host:port` the listener is bound to, when running.
    pub listen: Option<String>,
    /// PEM-encoded Artemis root CA. Harness callers typically write this
    /// to a temp file and point curl / their traffic generator at it.
    pub ca_pem: String,
}

pub struct ProxyStatus;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyStatus {
    fn name(&self) -> &'static str {
        "proxy.status"
    }
    fn description(&self) -> &'static str {
        "Is the intercepting proxy running? Returns the listen address and the CA path when it is."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ProxyStatusArgs;
    type Output = ProxyStatusOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let proxy = ctx.state.proxy.lock();
        let listen = proxy.as_ref().map(|h| h.listen.to_string());
        let ca_pem = ctx.state.root_ca.cert_pem().to_string();
        Ok(ProxyStatusOut {
            running: proxy.is_some(),
            listen,
            ca_pem,
        })
    }
}

/// Serialises starting and stopping the proxy, whichever surface asks. Binding
/// is async, so checking the slot and filling it cannot share its own lock.
static PROXY_CONTROL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Start the proxy on `listen` and return the bound address. Fails if one is
/// already running.
pub async fn start_proxy(deps: &AppDeps, listen: SocketAddr) -> anyhow::Result<SocketAddr> {
    let _control = PROXY_CONTROL.lock().await;
    anyhow::ensure!(deps.proxy.lock().is_none(), "proxy already running");
    let handle = ProxyServer::new(
        ProxyConfig { listen },
        deps.root_ca.clone(),
        deps.minter.clone(),
        deps.scope.clone(),
        deps.ingest.clone(),
        deps.interceptor.clone(),
    )
    .with_ws_frames(deps.ws_frames.clone())
    // The shared bus is what the passive scanner, plugin checks and UI consume.
    .with_events(deps.event_bus.clone())
    .start()
    .await?;
    let bound = handle.listen;
    *deps.proxy.lock() = Some(handle);
    Ok(bound)
}

/// Stop the proxy. Returns whether one was running.
pub async fn stop_proxy(deps: &AppDeps) -> bool {
    let _control = PROXY_CONTROL.lock().await;
    let handle = deps.proxy.lock().take();
    if let Some(h) = &handle {
        h.cancel.cancel();
    }
    handle.is_some()
}

// ---------------------------------------------------------------------------
// proxy.start
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyStartArgs {
    /// Loopback `ip:port` to listen on, e.g. `"127.0.0.1:8080"`. Port `0`
    /// picks a free port and the actual addr comes back in the response.
    pub listen: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyStartOut {
    pub listen: String,
}

pub struct ProxyStart;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyStart {
    fn name(&self) -> &'static str {
        "proxy.start"
    }
    fn description(&self) -> &'static str {
        "Start the HTTPS-intercepting proxy on a loopback address. Errors if one is already running."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ProxyStartArgs;
    type Output = ProxyStartOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let addr = SocketAddr::from_str(&args.listen)
            .map_err(|e| ToolError::internal(format!("bad listen address: {e}")))?;
        // The proxy has no authentication, so exposing it to the network is
        // left to the person at the desktop app.
        if !addr.ip().to_canonical().is_loopback() {
            return Err(ToolError::internal(format!(
                "proxy.start only listens on loopback addresses such as 127.0.0.1:8080, not {addr}"
            )));
        }
        let listen = start_proxy(ctx.state, addr)
            .await
            .map_err(|e| ToolError::internal(format!("proxy start failed: {e}")))?
            .to_string();
        Ok(ProxyStartOut { listen })
    }
}

// ---------------------------------------------------------------------------
// proxy.stop
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyStopArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyStopOut {
    pub was_running: bool,
}

pub struct ProxyStop;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyStop {
    fn name(&self) -> &'static str {
        "proxy.stop"
    }
    fn description(&self) -> &'static str {
        "Stop the proxy if it is running. No-op (returns was_running=false) when it isn't."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ProxyStopArgs;
    type Output = ProxyStopOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let was_running = stop_proxy(ctx.state).await;
        Ok(ProxyStopOut { was_running })
    }
}

// ---------------------------------------------------------------------------
// proxy.list_requests  (paginated, filters on host / status / before-id /
//                      free-text search)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyListRequestsArgs {
    /// Substring match on host.
    #[serde(default)]
    pub host_contains: Option<String>,
    /// Only rows whose HTTP response status is this exact code.
    #[serde(default)]
    pub status: Option<u16>,
    /// Opaque cursor: pass the `id` from the last row of the previous page
    /// to fetch rows strictly older than it.
    #[serde(default)]
    pub before_id: Option<String>,
    /// Max rows (clamped server-side).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Free-text search across host / path / method / response body.
    #[serde(default)]
    pub search: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyRequestRow {
    pub id: String,
    pub ts: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub status_code: Option<u16>,
    pub request_size: u64,
    pub response_size: u64,
    pub latency_ms: Option<u32>,
    pub protocol: String,
    pub ws_frame_count: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyListRequestsOut {
    pub rows: Vec<ProxyRequestRow>,
    /// `Some(id)` when more rows exist; pass as `before_id` on the next call.
    pub next_cursor: Option<String>,
}

pub struct ProxyListRequests;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyListRequests {
    fn name(&self) -> &'static str {
        "proxy.list_requests"
    }
    fn description(&self) -> &'static str {
        "Page through captured HTTP exchanges. Supports host/status/search filters and cursor pagination via before_id."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ProxyListRequestsArgs;
    type Output = ProxyListRequestsOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let filter = ExchangeFilter {
            host_contains: args.host_contains,
            status: args.status,
            before_id: args.before_id,
            limit: args.limit,
            search: args.search,
        };
        let summaries = ctx
            .state
            .history
            .list(&filter)
            .map_err(|e| ToolError::internal(format!("history list failed: {e}")))?;
        let next_cursor = summaries.last().map(|s| s.id.clone());
        let rows = summaries
            .into_iter()
            .map(|s| ProxyRequestRow {
                id: s.id,
                ts: s.ts,
                method: s.method,
                scheme: s.scheme,
                host: s.host,
                port: s.port,
                path: s.path,
                status_code: s.status_code,
                request_size: s.request_size,
                response_size: s.response_size,
                latency_ms: s.latency_ms,
                protocol: s.protocol,
                ws_frame_count: s.ws_frame_count,
            })
            .collect::<Vec<_>>();
        Ok(ProxyListRequestsOut { rows, next_cursor })
    }
}

// ---------------------------------------------------------------------------
// proxy.get_exchange — full request + response bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyGetExchangeArgs {
    pub id: String,
    /// Hard cap on bytes returned per body. Default 1 MiB; `None` means
    /// "no cap, send everything." MCP transports are text-oriented, so a
    /// huge binary response can overwhelm a harness.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyExchangeDetail {
    pub id: String,
    /// Raw request bytes, base64-encoded.
    pub request_b64: String,
    pub request_truncated: bool,
    /// Raw response bytes, base64-encoded. `None` if the exchange has no
    /// recorded response yet (in-flight, dropped, or WS upgrade).
    pub response_b64: Option<String>,
    pub response_truncated: bool,
}

pub struct ProxyGetExchange;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyGetExchange {
    fn name(&self) -> &'static str {
        "proxy.get_exchange"
    }
    fn description(&self) -> &'static str {
        "Fetch the full request + response bodies for a single exchange id."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ProxyGetExchangeArgs;
    type Output = ProxyExchangeDetail;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let cap = args.max_body_bytes.unwrap_or(1024 * 1024) as usize;
        let b64 = base64::engine::general_purpose::STANDARD;

        let req = ctx
            .state
            .history
            .get_request(&args.id)
            .map_err(|e| ToolError::internal(format!("fetch request: {e}")))?
            .ok_or_else(|| ToolError::internal(format!("no exchange with id {}", args.id)))?;
        let (req_bytes, req_trunc) = truncate(&req, cap);
        let request_b64 = b64.encode(req_bytes);

        let resp_opt = ctx
            .state
            .history
            .get_response(&args.id)
            .map_err(|e| ToolError::internal(format!("fetch response: {e}")))?;
        let (resp_b64, resp_trunc) = match resp_opt {
            Some(b) => {
                let (slice, t) = truncate(&b, cap);
                (Some(b64.encode(slice)), t)
            }
            None => (None, false),
        };

        Ok(ProxyExchangeDetail {
            id: args.id,
            request_b64,
            request_truncated: req_trunc,
            response_b64: resp_b64,
            response_truncated: resp_trunc,
        })
    }
}

fn truncate(b: &[u8], cap: usize) -> (&[u8], bool) {
    if b.len() > cap {
        (&b[..cap], true)
    } else {
        (b, false)
    }
}

// ===========================================================================
// proxy.rewrite_rules_get / proxy.rewrite_rules_set / proxy.rewrite_test
// (mirror ipc commands proxy_rules_list / proxy_rules_set / proxy_rules_test)
// ===========================================================================

use artemis_proxy::{MatchType, RewriteDirection, RewriteRule, RewriteTarget};

fn rewrite_direction_str(d: RewriteDirection) -> &'static str {
    match d {
        RewriteDirection::Request => "request",
        RewriteDirection::Response => "response",
        RewriteDirection::Both => "both",
    }
}

fn rewrite_match_type_str(m: MatchType) -> &'static str {
    match m {
        MatchType::Literal => "literal",
        MatchType::Regex => "regex",
    }
}

fn rewrite_target_to_row(t: &RewriteTarget) -> (&'static str, Option<String>) {
    match t {
        RewriteTarget::HeaderName => ("header_name", None),
        RewriteTarget::HeaderValue { name } => ("header_value", Some(name.clone())),
        RewriteTarget::FirstLine => ("first_line", None),
        RewriteTarget::Body => ("body", None),
        RewriteTarget::QueryParam { name } => ("query_param", Some(name.clone())),
        RewriteTarget::FormParam { name } => ("form_param", Some(name.clone())),
    }
}

fn rewrite_rule_to_row(r: &RewriteRule) -> artemis_history::RewriteRuleRow {
    let (target, target_arg) = rewrite_target_to_row(&r.target);
    artemis_history::RewriteRuleRow {
        id: r.id,
        position: r.position,
        enabled: r.enabled,
        direction: rewrite_direction_str(r.direction).into(),
        target: target.into(),
        target_arg,
        match_type: rewrite_match_type_str(r.match_type).into(),
        match_text: r.match_text.clone(),
        replace_text: r.replace_text.clone(),
        method: r.method.clone(),
        host_glob: r.host_glob.clone(),
        path_glob: r.path_glob.clone(),
        status_min: r.status_min,
        status_max: r.status_max,
    }
}

// --- proxy.rewrite_rules_get -----------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyRewriteRulesGetArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyRewriteRulesGetOut {
    /// Match-and-replace rules as JSON objects (see `RewriteRule`).
    pub rules: Vec<serde_json::Value>,
}

pub struct ProxyRewriteRulesGet;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyRewriteRulesGet {
    fn name(&self) -> &'static str {
        "proxy.rewrite_rules_get"
    }
    fn description(&self) -> &'static str {
        "List the match-and-replace (rewrite) rules applied to in-flight traffic."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ProxyRewriteRulesGetArgs;
    type Output = ProxyRewriteRulesGetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rules = ctx
            .state
            .interceptor
            .rewrite_rules()
            .iter()
            .map(|r| serde_json::to_value(r).unwrap_or(serde_json::Value::Null))
            .collect();
        Ok(ProxyRewriteRulesGetOut { rules })
    }
}

// --- proxy.rewrite_rules_set -----------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyRewriteRulesSetArgs {
    /// Full replacement list; each entry deserialises into a `RewriteRule`.
    pub rules: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyRewriteRulesSetOut {
    pub count: usize,
}

pub struct ProxyRewriteRulesSet;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyRewriteRulesSet {
    fn name(&self) -> &'static str {
        "proxy.rewrite_rules_set"
    }
    fn description(&self) -> &'static str {
        "Replace the match-and-replace rule set (compiled live + persisted to SQLite). Rejects invalid regexes."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ProxyRewriteRulesSetArgs;
    type Output = ProxyRewriteRulesSetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rules: Vec<RewriteRule> = args
            .rules
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .map_err(|e| ToolError::internal(format!("bad rewrite rule: {e}")))?;
        ctx.state
            .interceptor
            .set_rewrite_rules(rules.clone())
            .map_err(|e| ToolError::internal(format!("compile rewrite rules: {e}")))?;
        let rows: Vec<_> = rules.iter().map(rewrite_rule_to_row).collect();
        ctx.state
            .history
            .save_rewrite_rules(&rows)
            .map_err(|e| ToolError::internal(format!("persist rewrite rules: {e}")))?;
        Ok(ProxyRewriteRulesSetOut { count: rows.len() })
    }
}

// --- proxy.rewrite_test ----------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyRewriteTestArgs {
    /// A single `RewriteRule` to try (JSON object).
    pub rule: serde_json::Value,
    /// Sample bytes to run the rule over, base64-encoded.
    pub sample_b64: String,
    /// `"request"` (default) or `"response"`.
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyRewriteTestOut {
    /// Input bytes, base64-encoded (echoed back).
    pub before_b64: String,
    /// Rewritten bytes, base64-encoded.
    pub after_b64: String,
    /// Total number of substitutions applied.
    pub applications: usize,
}

pub struct ProxyRewriteTest;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyRewriteTest {
    fn name(&self) -> &'static str {
        "proxy.rewrite_test"
    }
    fn description(&self) -> &'static str {
        "Dry-run one match-and-replace rule over a sample buffer and return the before/after bytes."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ProxyRewriteTestArgs;
    type Output = ProxyRewriteTestOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let rule: RewriteRule = serde_json::from_value(args.rule)
            .map_err(|e| ToolError::internal(format!("bad rule: {e}")))?;
        let sample = b64
            .decode(args.sample_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("sample_b64 decode: {e}")))?;
        let set = artemis_proxy::compile(&[rule])
            .map_err(|e| ToolError::internal(format!("compile: {e}")))?;
        let mut buf = bytes::BytesMut::from(&sample[..]);
        let ctx_rw = artemis_proxy::RewriteCtx {
            method: args.method.as_deref().unwrap_or("GET"),
            host: args.host.as_deref().unwrap_or(""),
            path: args.path.as_deref().unwrap_or("/"),
            status: args.status,
        };
        let apps = if args.direction.as_deref() == Some("response") {
            artemis_proxy::rewrite_apply_response(&mut buf, &set, &ctx_rw)
        } else {
            artemis_proxy::rewrite_apply_request(&mut buf, &set, &ctx_rw)
        };
        Ok(ProxyRewriteTestOut {
            before_b64: b64.encode(&sample),
            after_b64: b64.encode(&buf),
            applications: apps.iter().map(|a| a.count).sum(),
        })
    }
}

// ===========================================================================
// proxy.ws_frames  (mirror proxy_websocket_frames)
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyWsFramesArgs {
    pub exchange_id: String,
    /// Only frames with `seq` strictly greater than this (pagination cursor).
    #[serde(default)]
    pub offset: Option<i64>,
    /// Max frames to return (clamped to 5000; default 500).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct WsFrameIO {
    pub seq: i64,
    pub ts: i64,
    pub direction: String,
    pub opcode: u8,
    pub fin: bool,
    pub size: usize,
    pub preview: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyWsFramesOut {
    pub frames: Vec<WsFrameIO>,
}

pub struct ProxyWsFrames;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyWsFrames {
    fn name(&self) -> &'static str {
        "proxy.ws_frames"
    }
    fn description(&self) -> &'static str {
        "Page through captured WebSocket frames for one upgraded exchange."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ProxyWsFramesArgs;
    type Output = ProxyWsFramesOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let limit = args.limit.unwrap_or(500).min(5_000);
        let frames = ctx
            .state
            .ws_frames
            .list_frames(&args.exchange_id, args.offset, limit)
            .map_err(|e| ToolError::internal(format!("proxy.ws_frames: {e}")))?
            .into_iter()
            .map(|f| WsFrameIO {
                seq: f.seq,
                ts: f.ts,
                direction: f.direction,
                opcode: f.opcode,
                fin: f.fin,
                size: f.size,
                preview: f.preview,
            })
            .collect();
        Ok(ProxyWsFramesOut { frames })
    }
}

// ===========================================================================
// proxy.clear_history  (mirror clear_history)
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProxyClearHistoryArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProxyClearHistoryOut {
    /// Number of exchanges deleted.
    pub cleared: usize,
}

pub struct ProxyClearHistory;

#[async_trait]
impl ToolHandler<AppDeps> for ProxyClearHistory {
    fn name(&self) -> &'static str {
        "proxy.clear_history"
    }
    fn description(&self) -> &'static str {
        "Delete all captured proxy history (exchanges + bodies). Irreversible."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ProxyClearHistoryArgs;
    type Output = ProxyClearHistoryOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let history = ctx.state.history.clone();
        let cleared = tokio::task::spawn_blocking(move || history.clear_all())
            .await
            .map_err(anyhow::Error::from)
            .and_then(|cleared| cleared)
            .map_err(|e| ToolError::internal(format!("proxy.clear_history: {e}")))?;
        Ok(ProxyClearHistoryOut { cleared })
    }
}

// ===========================================================================
// sitemap.get  (mirror site_map)
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SitemapGetArgs {
    /// Case-insensitive host substring filter; omit for every host.
    #[serde(default)]
    pub host_filter: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SiteMapNodeIO {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub methods: Vec<String>,
    pub status_codes: Vec<u16>,
    pub last_seen: String,
    pub count: u32,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SitemapGetOut {
    pub nodes: Vec<SiteMapNodeIO>,
}

pub struct SitemapGet;

#[async_trait]
impl ToolHandler<AppDeps> for SitemapGet {
    fn name(&self) -> &'static str {
        "sitemap.get"
    }
    fn description(&self) -> &'static str {
        "Aggregated site map: every (scheme, host, port, path) endpoint seen in history, with method/status/count stats."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = SitemapGetArgs;
    type Output = SitemapGetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let filter = args.host_filter.map(|h| h.to_ascii_lowercase());
        let nodes = ctx
            .state
            .history
            .site_map()
            .map_err(|e| ToolError::internal(format!("sitemap.get: {e}")))?
            .into_iter()
            .filter(|n| {
                filter
                    .as_deref()
                    .is_none_or(|f| n.host.to_ascii_lowercase().contains(f))
            })
            .map(|n| SiteMapNodeIO {
                scheme: n.scheme,
                host: n.host,
                port: n.port,
                path: n.path,
                methods: n.methods,
                status_codes: n.status_codes,
                last_seen: n.last_seen,
                count: n.count,
            })
            .collect();
        Ok(SitemapGetOut { nodes })
    }
}

/// `proxy.get_exchange` pulls `base64` through at call time via a direct dep;
/// adding `base64` to the workspace table is cheap. If the workspace table
/// doesn't carry it yet, add `base64 = { workspace = true }` to this crate's
/// Cargo.toml — see the top of this file.
#[cfg(doctest)]
#[allow(dead_code)]
fn _base64_docstring_anchor() {}

// Pull in the base64 engine directly; the workspace already depends on it
// via `artemis-decoder`.
#[allow(unused_imports)]
use base64 as _base64_import;
