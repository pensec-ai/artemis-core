//! `macros.*`, `session_rules.*`, `ratelimit.set`, `scanner.schedule(s)` —
//! the automation bus tools. Thin wrappers over `artemis-sessions`,
//! the `SendEngine` governor, and `artemis-scheduler`.

use std::collections::HashSet;

use anyhow::Context as _;
use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_scheduler::ScheduleAction;
use artemis_sessions::{LogoutDetector, Macro, MacroStep, SessionRule};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::deps::AppDeps;

fn breaker_str(s: artemis_sendengine::BreakerState) -> &'static str {
    match s {
        artemis_sendengine::BreakerState::Closed => "closed",
        artemis_sendengine::BreakerState::Open => "open",
        artemis_sendengine::BreakerState::HalfOpen => "half_open",
    }
}

/// Save captured exchanges, in the given order, as a macro.
pub fn record_macro(
    history: &artemis_history::HistoryStore,
    store: &artemis_sessions::SessionStore,
    name: String,
    exchange_ids: &[String],
) -> anyhow::Result<Macro> {
    anyhow::ensure!(
        !exchange_ids.is_empty(),
        "a macro needs at least one request"
    );
    let mut steps = Vec::new();
    for (i, id) in exchange_ids.iter().enumerate() {
        let summary = history
            .get_summary(id)?
            .with_context(|| format!("no exchange {id}"))?;
        let raw = history
            .get_request(id)?
            .with_context(|| format!("no request bytes for {id}"))?;
        steps.push(MacroStep {
            seq: i as u32,
            scheme: summary.scheme,
            host: summary.host,
            port: summary.port,
            raw,
            extract: Vec::new(),
            inject: Vec::new(),
        });
    }
    let m = Macro {
        id: Uuid::now_v7(),
        name,
        steps,
    };
    store.save_macro(&m)?;
    Ok(m)
}

fn parse_uuid(s: &str, what: &str) -> Result<Uuid, ToolError> {
    Uuid::parse_str(s).map_err(|_| ToolError::internal(format!("invalid {what} id: {s}")))
}

// ---------------------------------------------------------------------------
// macros.record
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MacrosRecordArgs {
    pub name: String,
    /// Captured exchange ids, in replay order.
    pub exchange_ids: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct MacrosRecordOut {
    pub id: String,
    pub steps: usize,
}

pub struct MacrosRecord;

#[async_trait]
impl ToolHandler<AppDeps> for MacrosRecord {
    fn name(&self) -> &'static str {
        "macros.record"
    }
    fn description(&self) -> &'static str {
        "Save an ordered macro (e.g. a login flow) from selected captured exchanges, for later replay."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = MacrosRecordArgs;
    type Output = MacrosRecordOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let m = record_macro(
            &ctx.state.history,
            &ctx.state.session_store,
            args.name,
            &args.exchange_ids,
        )
        .map_err(|e| ToolError::internal(format!("macros.record: {e}")))?;
        Ok(MacrosRecordOut {
            id: m.id.to_string(),
            steps: m.steps.len(),
        })
    }
}

// ---------------------------------------------------------------------------
// macros.list
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MacrosListArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct MacroSummaryIO {
    pub id: String,
    pub name: String,
    pub step_count: u32,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct MacrosListOut {
    pub macros: Vec<MacroSummaryIO>,
}

pub struct MacrosList;

#[async_trait]
impl ToolHandler<AppDeps> for MacrosList {
    fn name(&self) -> &'static str {
        "macros.list"
    }
    fn description(&self) -> &'static str {
        "List stored macros with their step counts."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = MacrosListArgs;
    type Output = MacrosListOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let macros = ctx
            .state
            .session_store
            .list_macros()
            .map_err(|e| ToolError::internal(format!("macros.list: {e}")))?
            .into_iter()
            .map(|m| MacroSummaryIO {
                id: m.id.to_string(),
                name: m.name,
                step_count: m.step_count,
            })
            .collect();
        Ok(MacrosListOut { macros })
    }
}

// ---------------------------------------------------------------------------
// macros.replay
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MacrosReplayArgs {
    pub macro_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct MacrosReplayOut {
    pub cookies: usize,
    pub vars: usize,
}

pub struct MacrosReplay;

#[async_trait]
impl ToolHandler<AppDeps> for MacrosReplay {
    fn name(&self) -> &'static str {
        "macros.replay"
    }
    fn description(&self) -> &'static str {
        "Replay a macro now (generates authentication traffic through the scope-gated send engine)."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = MacrosReplayArgs;
    type Output = MacrosReplayOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let id = parse_uuid(&args.macro_id, "macro")?;
        let m = ctx
            .state
            .session_store
            .get_macro(id)
            .map_err(|e| ToolError::internal(format!("macros.replay: {e}")))?
            .ok_or_else(|| ToolError::internal(format!("no macro {id}")))?;
        let result = m
            .replay(&ctx.state.send_engine)
            .await
            .map_err(|e| ToolError::internal(format!("macros.replay: {e}")))?;
        Ok(MacrosReplayOut {
            cookies: result.jar.cookies().len(),
            vars: result.vars.len(),
        })
    }
}

// ---------------------------------------------------------------------------
// session_rules.set
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionRulesSetArgs {
    /// Existing rule id to replace, or omit to create a new one.
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub host_suffix: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Tools this rule binds: "scanner" | "intruder" | "repeater" | …
    pub tools: Vec<String>,
    #[serde(default)]
    pub macro_id: Option<String>,
    /// Logout detector: statuses treated as logged-out.
    #[serde(default)]
    pub logout_status: Vec<u16>,
    #[serde(default)]
    pub logout_redirect: Option<String>,
    #[serde(default)]
    pub logout_body_regex: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SessionRulesSetOut {
    pub id: String,
}

pub struct SessionRulesSet;

#[async_trait]
impl ToolHandler<AppDeps> for SessionRulesSet {
    fn name(&self) -> &'static str {
        "session_rules.set"
    }
    fn description(&self) -> &'static str {
        "Create or replace a session-handling rule: scope (host/path), bound tools, login macro, and logout detector."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = SessionRulesSetArgs;
    type Output = SessionRulesSetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let id = match &args.id {
            Some(s) => parse_uuid(s, "rule")?,
            None => Uuid::now_v7(),
        };
        let macro_id = match &args.macro_id {
            Some(s) => Some(parse_uuid(s, "macro")?),
            None => None,
        };
        let rule = SessionRule {
            id,
            name: args.name,
            enabled: args.enabled,
            position: 0,
            host_suffix: args.host_suffix,
            path_prefix: args.path_prefix,
            tools: args.tools.into_iter().collect::<HashSet<_>>(),
            macro_id,
            logout: LogoutDetector {
                status: args.logout_status,
                redirect_to: args.logout_redirect,
                body_regex: args.logout_body_regex,
            },
        };
        ctx.state
            .session_manager
            .set_rule(rule)
            .map_err(|e| ToolError::internal(format!("session_rules.set: {e}")))?;
        Ok(SessionRulesSetOut { id: id.to_string() })
    }
}

// ---------------------------------------------------------------------------
// session_rules.list
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionRulesListArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SessionRuleIO {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub host_suffix: Option<String>,
    pub path_prefix: Option<String>,
    pub tools: Vec<String>,
    pub macro_id: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SessionRulesListOut {
    pub rules: Vec<SessionRuleIO>,
}

pub struct SessionRulesList;

#[async_trait]
impl ToolHandler<AppDeps> for SessionRulesList {
    fn name(&self) -> &'static str {
        "session_rules.list"
    }
    fn description(&self) -> &'static str {
        "List session-handling rules and which tools/hosts they bind."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = SessionRulesListArgs;
    type Output = SessionRulesListOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rules = ctx
            .state
            .session_manager
            .list_rules()
            .into_iter()
            .map(|r| SessionRuleIO {
                id: r.id.to_string(),
                name: r.name,
                enabled: r.enabled,
                host_suffix: r.host_suffix,
                path_prefix: r.path_prefix,
                tools: r.tools.into_iter().collect(),
                macro_id: r.macro_id.map(|m| m.to_string()),
            })
            .collect();
        Ok(SessionRulesListOut { rules })
    }
}

// ---------------------------------------------------------------------------
// ratelimit.set
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RatelimitSetArgs {
    /// Host to set an override for; omit to set the global default.
    #[serde(default)]
    pub host: Option<String>,
    /// Remove the host's override instead, so the global default applies.
    #[serde(default)]
    pub clear: bool,
    /// Sustained requests/sec (null = unthrottled).
    #[serde(default)]
    pub rate_per_sec: Option<f64>,
    /// Max concurrent in-flight requests (default 16).
    #[serde(default)]
    pub concurrency: Option<usize>,
    /// Consecutive failures that trip the breaker (default 5).
    #[serde(default)]
    pub breaker_threshold: Option<u32>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RatelimitSetOut {
    pub applied: bool,
}

pub struct RatelimitSet;

#[async_trait]
impl ToolHandler<AppDeps> for RatelimitSet {
    fn name(&self) -> &'static str {
        "ratelimit.set"
    }
    fn description(&self) -> &'static str {
        "Set the global default or a per-host rate / concurrency / circuit-breaker policy. Covers every tool that sends requests and is kept across restarts."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = RatelimitSetArgs;
    type Output = RatelimitSetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let gov = ctx.state.send_engine.governor();
        let history = &ctx.state.history;
        if args.clear {
            let host = args
                .host
                .ok_or_else(|| ToolError::internal("clear needs a host"))?;
            crate::ratelimit::clear(history, gov, &host)
                .map_err(|e| ToolError::internal(format!("ratelimit.set: {e}")))?;
            return Ok(RatelimitSetOut { applied: true });
        }
        let base = artemis_sendengine::Policy::default();
        let policy = artemis_sendengine::Policy {
            rate_per_sec: args.rate_per_sec,
            concurrency: args.concurrency.unwrap_or(base.concurrency),
            breaker_threshold: args.breaker_threshold.unwrap_or(base.breaker_threshold),
            ..base
        };
        crate::ratelimit::set(history, gov, args.host.as_deref(), policy)
            .map_err(|e| ToolError::internal(format!("ratelimit.set: {e}")))?;
        Ok(RatelimitSetOut { applied: true })
    }
}

// ---------------------------------------------------------------------------
// scanner.schedule
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScannerScheduleArgs {
    pub name: String,
    /// 5-field cron expression (UTC). Weekdays: 0 or 7 is Sunday.
    pub cron: String,
    /// "active_scan" | "crawl".
    pub kind: String,
    /// Seed target: a URL, or for active_scan also a captured exchange id. A
    /// URL makes active_scan cover the captured requests beneath it.
    pub target: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScannerScheduleOut {
    pub id: String,
    pub next_run: Option<String>,
}

pub struct ScannerSchedule;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerSchedule {
    fn name(&self) -> &'static str {
        "scanner.schedule"
    }
    fn description(&self) -> &'static str {
        "Create a recurring scheduled scan or crawl (cron + target). Each run asks for approval. Session rules bound to the scanner apply to scans."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = ScannerScheduleArgs;
    type Output = ScannerScheduleOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let action = ScheduleAction {
            kind: args.kind,
            target: args.target,
            profile: None,
            session_rule: None,
        };
        let sched = ctx
            .state
            .scheduler
            .create(args.name, args.cron, action)
            .map_err(|e| ToolError::internal(format!("scanner.schedule: {e}")))?;
        Ok(ScannerScheduleOut {
            id: sched.id,
            next_run: sched.next_run,
        })
    }
}

// ---------------------------------------------------------------------------
// scanner.schedules
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScannerSchedulesArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScheduleIO {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub cron: String,
    pub kind: String,
    pub target: String,
    pub next_run: Option<String>,
    pub last_run: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScannerSchedulesOut {
    pub schedules: Vec<ScheduleIO>,
}

pub struct ScannerSchedules;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerSchedules {
    fn name(&self) -> &'static str {
        "scanner.schedules"
    }
    fn description(&self) -> &'static str {
        "List scheduled scans/crawls with their next-run times."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ScannerSchedulesArgs;
    type Output = ScannerSchedulesOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let schedules = ctx
            .state
            .scheduler
            .list()
            .map_err(|e| ToolError::internal(format!("scanner.schedules: {e}")))?
            .into_iter()
            .map(|s| ScheduleIO {
                id: s.id,
                name: s.name,
                enabled: s.enabled,
                cron: s.cron,
                kind: s.action.kind,
                target: s.action.target,
                next_run: s.next_run,
                last_run: s.last_run,
            })
            .collect();
        Ok(ScannerSchedulesOut { schedules })
    }
}

// ---------------------------------------------------------------------------
// scanner.schedule_set_enabled  (mirror schedule_set_enabled)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScheduleSetEnabledArgs {
    pub id: String,
    pub enabled: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScheduleMutateOut {
    /// `false` when no schedule with that id existed.
    pub found: bool,
}

pub struct ScannerScheduleSetEnabled;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerScheduleSetEnabled {
    fn name(&self) -> &'static str {
        "scanner.schedule_set_enabled"
    }
    fn description(&self) -> &'static str {
        "Enable or disable a scheduled scan/crawl without deleting it."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ScheduleSetEnabledArgs;
    type Output = ScheduleMutateOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let found = ctx
            .state
            .scheduler
            .set_enabled(&args.id, args.enabled)
            .map_err(|e| ToolError::internal(format!("scanner.schedule_set_enabled: {e}")))?;
        Ok(ScheduleMutateOut { found })
    }
}

// ---------------------------------------------------------------------------
// scanner.schedule_delete  (mirror schedule_delete)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScheduleDeleteArgs {
    pub id: String,
}

pub struct ScannerScheduleDelete;

#[async_trait]
impl ToolHandler<AppDeps> for ScannerScheduleDelete {
    fn name(&self) -> &'static str {
        "scanner.schedule_delete"
    }
    fn description(&self) -> &'static str {
        "Delete a scheduled scan/crawl."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = ScheduleDeleteArgs;
    type Output = ScheduleMutateOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let found = ctx
            .state
            .scheduler
            .delete(&args.id)
            .map_err(|e| ToolError::internal(format!("scanner.schedule_delete: {e}")))?;
        Ok(ScheduleMutateOut { found })
    }
}

// ---------------------------------------------------------------------------
// ratelimit.get  (mirror ratelimit_get)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RatelimitGetArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct HostLimitIO {
    pub host: String,
    pub rate_per_sec: Option<f64>,
    pub concurrency: usize,
    /// `"closed"`, `"open"`, or `"half_open"`.
    pub breaker_state: String,
    /// False when the host just follows the global default.
    pub overridden: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RatelimitGetOut {
    pub default_rate_per_sec: Option<f64>,
    pub default_concurrency: usize,
    pub hosts: Vec<HostLimitIO>,
}

pub struct RatelimitGet;

#[async_trait]
impl ToolHandler<AppDeps> for RatelimitGet {
    fn name(&self) -> &'static str {
        "ratelimit.get"
    }
    fn description(&self) -> &'static str {
        "Read the global default and per-host rate / concurrency / circuit-breaker policies."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = RatelimitGetArgs;
    type Output = RatelimitGetOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let gov = ctx.state.send_engine.governor();
        let def = gov.default_policy();
        let hosts = gov
            .snapshot_hosts()
            .into_iter()
            .map(|h| HostLimitIO {
                host: h.host,
                rate_per_sec: h.policy.rate_per_sec,
                concurrency: h.policy.concurrency,
                breaker_state: breaker_str(h.breaker).to_string(),
                overridden: h.overridden,
            })
            .collect();
        Ok(RatelimitGetOut {
            default_rate_per_sec: def.rate_per_sec,
            default_concurrency: def.concurrency,
            hosts,
        })
    }
}

// ---------------------------------------------------------------------------
// session_rules.cookie_jar  (mirror cookie_jar_get)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionRulesCookieJarArgs {
    pub rule_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CookieIO {
    pub domain: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub secure: bool,
    pub http_only: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SessionRulesCookieJarOut {
    pub cookies: Vec<CookieIO>,
}

pub struct SessionRulesCookieJar;

#[async_trait]
impl ToolHandler<AppDeps> for SessionRulesCookieJar {
    fn name(&self) -> &'static str {
        "session_rules.cookie_jar"
    }
    fn description(&self) -> &'static str {
        "Dump the cookie jar a session-handling rule has accumulated (empty when the rule has no jar yet)."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = SessionRulesCookieJarArgs;
    type Output = SessionRulesCookieJarOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rid = parse_uuid(&args.rule_id, "rule")?;
        let cookies = match ctx.state.session_manager.jar(rid) {
            Some(jar) => jar
                .cookies()
                .iter()
                .map(|c| CookieIO {
                    domain: c.domain.clone(),
                    path: c.path.clone(),
                    name: c.name.clone(),
                    value: c.value.clone(),
                    secure: c.secure,
                    http_only: c.http_only,
                })
                .collect(),
            None => Vec::new(),
        };
        Ok(SessionRulesCookieJarOut { cookies })
    }
}
