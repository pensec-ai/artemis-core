//! Central assembly point: wires the other crates into a single in-process
//! runtime (`Artemis`) and exposes it to the React UI through Tauri commands.
//! RPC is the `#[tauri::command]` functions in [`commands`]; `ProxyEvent`s are
//! fanned out over a `broadcast` channel via `app.emit("proxy-event", …)`.

use anyhow::Result;
use artemis_core::ProxyEvent;
use artemis_history::{
    BlobStore, HistoryStore, IngestActor, IngestHandle, InterceptRuleRow, ScopeRuleRow,
    WsFrameStore,
};
use artemis_intruder::IntruderStore;
use artemis_proxy::{InterceptRule, InterceptRuleAction, Interceptor, ProxyHandle};
use artemis_repeater::Repeater;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use artemis_tls_ca::{LeafMinter, RootCa};
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;

fn rule_to_row(r: &ScopeRule) -> ScopeRuleRow {
    ScopeRuleRow {
        include: r.include,
        host_suffix: r.host_suffix.clone(),
        host_regex: r.host_regex.clone(),
        path_prefix: r.path_prefix.clone(),
        https_only: r.https_only,
    }
}

fn row_to_rule(r: ScopeRuleRow) -> ScopeRule {
    ScopeRule {
        include: r.include,
        host_suffix: r.host_suffix,
        host_regex: r.host_regex,
        path_prefix: r.path_prefix,
        https_only: r.https_only,
    }
}

fn intercept_rule_to_row(r: &InterceptRule) -> InterceptRuleRow {
    InterceptRuleRow {
        action: action_to_str(r.action).into(),
        method: r.method.clone(),
        host_contains: r.host_contains.clone(),
        path_contains: r.path_contains.clone(),
        direction: rule_direction_str(r.direction).into(),
        status_min: r.status_min,
        status_max: r.status_max,
    }
}

fn row_to_intercept_rule(r: InterceptRuleRow) -> InterceptRule {
    InterceptRule {
        action: parse_action(&r.action),
        method: r.method,
        host_contains: r.host_contains,
        path_contains: r.path_contains,
        direction: parse_rule_direction(&r.direction),
        status_min: r.status_min,
        status_max: r.status_max,
    }
}

fn rule_direction_str(d: artemis_proxy::RuleDirection) -> &'static str {
    match d {
        artemis_proxy::RuleDirection::Request => "request",
        artemis_proxy::RuleDirection::Response => "response",
        artemis_proxy::RuleDirection::Both => "both",
    }
}

fn parse_rule_direction(s: &str) -> artemis_proxy::RuleDirection {
    match s {
        "response" => artemis_proxy::RuleDirection::Response,
        "both" => artemis_proxy::RuleDirection::Both,
        _ => artemis_proxy::RuleDirection::Request,
    }
}

fn parse_action(s: &str) -> InterceptRuleAction {
    match s {
        "forward" => InterceptRuleAction::Forward,
        "drop" => InterceptRuleAction::Drop,
        // "intercept" or any unknown legacy value — the safe fallback is to
        // pause for a UI decision, which is the pre-rules behaviour.
        _ => InterceptRuleAction::Intercept,
    }
}

fn action_to_str(a: InterceptRuleAction) -> &'static str {
    match a {
        InterceptRuleAction::Intercept => "intercept",
        InterceptRuleAction::Forward => "forward",
        InterceptRuleAction::Drop => "drop",
    }
}

pub(crate) fn parse_default_action(s: &str) -> InterceptRuleAction {
    parse_action(s)
}

pub(crate) fn default_action_str(a: InterceptRuleAction) -> &'static str {
    action_to_str(a)
}

// ---------------------------------------------------------------------------
// Match-and-replace converters
// ---------------------------------------------------------------------------

fn rewrite_direction_str(d: artemis_proxy::RewriteDirection) -> &'static str {
    use artemis_proxy::RewriteDirection::*;
    match d {
        Request => "request",
        Response => "response",
        Both => "both",
    }
}

fn parse_rewrite_direction(s: &str) -> artemis_proxy::RewriteDirection {
    use artemis_proxy::RewriteDirection::*;
    match s {
        "response" => Response,
        "both" => Both,
        _ => Request,
    }
}

fn rewrite_match_type_str(m: artemis_proxy::MatchType) -> &'static str {
    match m {
        artemis_proxy::MatchType::Literal => "literal",
        artemis_proxy::MatchType::Regex => "regex",
    }
}

fn parse_rewrite_match_type(s: &str) -> artemis_proxy::MatchType {
    match s {
        "regex" => artemis_proxy::MatchType::Regex,
        _ => artemis_proxy::MatchType::Literal,
    }
}

fn rewrite_target_to_row(t: &artemis_proxy::RewriteTarget) -> (&'static str, Option<String>) {
    use artemis_proxy::RewriteTarget::*;
    match t {
        HeaderName => ("header_name", None),
        HeaderValue { name } => ("header_value", Some(name.clone())),
        FirstLine => ("first_line", None),
        Body => ("body", None),
        QueryParam { name } => ("query_param", Some(name.clone())),
        FormParam { name } => ("form_param", Some(name.clone())),
    }
}

fn rewrite_target_from_row(target: &str, arg: Option<String>) -> artemis_proxy::RewriteTarget {
    use artemis_proxy::RewriteTarget::*;
    match target {
        "header_name" => HeaderName,
        "header_value" => HeaderValue {
            name: arg.unwrap_or_default(),
        },
        "first_line" => FirstLine,
        "body" => Body,
        "query_param" => QueryParam {
            name: arg.unwrap_or_default(),
        },
        "form_param" => FormParam {
            name: arg.unwrap_or_default(),
        },
        _ => Body,
    }
}

pub(crate) fn rewrite_rule_to_row(
    r: &artemis_proxy::RewriteRule,
) -> artemis_history::RewriteRuleRow {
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

pub(crate) fn row_to_rewrite_rule(
    r: artemis_history::RewriteRuleRow,
) -> artemis_proxy::RewriteRule {
    artemis_proxy::RewriteRule {
        id: r.id,
        position: r.position,
        enabled: r.enabled,
        direction: parse_rewrite_direction(&r.direction),
        target: rewrite_target_from_row(&r.target, r.target_arg),
        match_type: parse_rewrite_match_type(&r.match_type),
        match_text: r.match_text,
        replace_text: r.replace_text,
        method: r.method,
        host_glob: r.host_glob,
        path_glob: r.path_glob,
        status_min: r.status_min,
        status_max: r.status_max,
    }
}

pub mod agent;
pub mod commands;
pub mod mcp;
pub mod mcp_http;
pub mod plugin_host;
pub mod scheduler_loop;
pub use agent::AgentManager;
pub use commands::*;
pub use mcp::{appdeps_from_artemis, GuiApprovalGateway, PendingApproval};
pub use mcp_http::HttpGatewayHandle;
pub use plugin_host::{init_plugin_host, plugin_dir, AppHostServices};
pub use scheduler_loop::spawn_scheduler;

/// The whole-app runtime. A single `Arc<Artemis>` is created at startup
/// (see [`Artemis::bootstrap`]) and handed to Tauri's state manager. Every
/// `#[tauri::command]` receives it as a `State<Arc<Artemis>>` parameter and
/// reads the pieces it needs.
pub struct Artemis {
    /// On-disk home for the CA, SQLite db, and blobs.
    pub data_dir: PathBuf,
    /// Shared SQLite pool, for workspace export (consistent VACUUM snapshot).
    pub pool: artemis_history::SqlitePool,
    /// Root certificate authority used to mint per-host leaf certs for MITM.
    pub root_ca: Arc<RootCa>,
    /// Cached leaf-cert minter; generates + memoises certs per host.
    pub minter: Arc<LeafMinter>,
    /// Compiled, runtime-queryable scope rules (what hosts/paths to MITM).
    pub scope: Arc<ScopeGuard>,
    /// Source-of-truth user rules; the compiled `scope` guard is derived from
    /// this. Shared via `Arc<Mutex<...>>` so an `AppDeps` built from this
    /// `Artemis` sees the same list — a GUI edit and an MCP `scope.set` write
    /// to the same slot.
    pub scope_rules: Arc<Mutex<Vec<ScopeRule>>>,
    /// Send-side of the ingest channel. `ProxyServer` and `Repeater` both
    /// hand records through this to be batch-inserted into SQLite.
    pub ingest: IngestHandle,
    /// Read-side of the project DB — list exchanges, fetch bodies, search.
    pub history: HistoryStore,
    /// Per-tab repeater state (raw request template, history of responses).
    pub repeater: Arc<Repeater>,
    /// Shared HTTP client the repeater + intruder + scanner use. Kept on
    /// `Artemis` (rather than constructed fresh per call) so the TLS client
    /// config + scope guard are built once.
    pub send_engine: SendEngine,
    /// Live intruder attacks, keyed by `SessionId`. Cleared on process exit.
    pub intruder: Arc<IntruderStore>,
    /// Broadcast bus used for interceptor events (plus proxy events, once a
    /// proxy is started). The IPC layer forwards everything to Tauri's
    /// webview via `app.emit("proxy-event", …)`.
    pub event_bus: broadcast::Sender<ProxyEvent>,
    /// State shared with the proxy: pause/forward/drop outbound requests.
    pub interceptor: Arc<Interceptor>,
    /// Per-frame WebSocket capture store. Same SQLite pool as `history`,
    /// distinct table.
    pub ws_frames: Arc<WsFrameStore>,
    /// `Some` while the proxy listener is running. `Mutex` guards against a
    /// `proxy_start` / `proxy_stop` race; `Arc<Mutex<...>>` shares the slot
    /// with `AppDeps` so an MCP `proxy.start` writes what the GUI reads.
    pub proxy: Arc<Mutex<Option<ProxyHandle>>>,
    /// Agent persistence: sessions, messages, hash-chained audit,
    /// memory. Built over the same SQLite pool as `history`.
    pub agent_store: artemis_history::AgentStore,
    /// Security findings store. Shared over the same SQLite pool as
    /// `history`; scanner, agent, plugins, and the UI all read/write it.
    pub findings: artemis_history::FindingStore,
    /// Vulnerability scanner (passive + active). The passive driver
    /// is spawned at bootstrap and observes the proxy event bus.
    pub scanner: Arc<artemis_scanner::Scanner>,
    /// HTTP crawler + content discovery.
    pub crawler: Arc<artemis_crawler::Crawler>,
    /// Crawl persistence (for `crawler.status`).
    pub crawl_store: artemis_crawler::CrawlStore,
    /// OAST collaborator client (swappable via `collaborator.configure`).
    pub collaborator: Arc<Mutex<Arc<dyn artemis_collaborator::CollabClient>>>,
    /// OAST payload + interaction persistence.
    pub collab_store: artemis_collaborator::CollabStore,
    /// Organizer shelf.
    pub organizer: artemis_history::Organizer,
    /// Plugin host handle. Empty until the driver (desktop-app /
    /// quiver) builds the `ToolRegistry` and the `PluginHost` over it, then
    /// `set`s this shared cell. Cloned into every `AppDeps` built from this
    /// `Artemis`, so one `set` makes the host visible to all of them.
    pub plugin_host:
        Arc<std::sync::OnceLock<Arc<artemis_plugins_host::PluginHost<artemis_tools::AppDeps>>>>,
    /// Automation: session manager (also the send engine's hooks),
    /// its store, and the cron scheduler.
    pub session_manager: Arc<artemis_sessions::SessionManager>,
    pub session_store: artemis_sessions::SessionStore,
    pub scheduler: Arc<artemis_scheduler::Scheduler>,
}

impl Artemis {
    pub async fn bootstrap(data_dir: PathBuf) -> Result<Self> {
        // Install the rustls process-wide crypto provider exactly once.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let root_ca = Arc::new(RootCa::load_or_create(&data_dir)?);
        let minter = Arc::new(LeafMinter::new(root_ca.clone()));

        let db_path = data_dir.join("project.sqlite");
        let blob_root = data_dir.join("blobs");
        let (actor, ingest, pool) = IngestActor::open(db_path, blob_root.clone())?;
        let blobs = Arc::new(BlobStore::open(blob_root.clone())?);
        let history = HistoryStore::new(pool.clone(), blobs.clone());
        let ws_frames = Arc::new(WsFrameStore::new(pool.clone(), blobs));
        // Keyed audit chain: the per-install secret lives in a 0600 file in
        // `data_dir`, separate from the SQLite DB, so a DB-only compromise
        // cannot forge the tool-action audit chain (defense-in-depth).
        let agent_store = artemis_history::AgentStore::with_audit_key(pool.clone(), &data_dir)?;
        let findings = artemis_history::FindingStore::new(pool.clone());
        let crawl_store = artemis_crawler::CrawlStore::new(pool.clone());
        let collab_store = artemis_collaborator::CollabStore::new(pool.clone());
        let organizer = artemis_history::Organizer::new(pool.clone());
        // Automation stores + manager (built before the send engine
        // so the engine can attach the session hooks).
        let session_store = artemis_sessions::SessionStore::new(pool.clone());
        let session_manager = Arc::new(artemis_sessions::SessionManager::with_store(
            artemis_sessions::SessionStore::new(pool.clone()),
        ));
        let _ = session_manager.load_from_store();
        let pool_for_export = pool.clone();
        let scheduler = Arc::new(artemis_scheduler::Scheduler::new(pool));

        // No persisted rules means deny-all.
        let rules: Vec<ScopeRule> = history
            .load_scope_rules()?
            .into_iter()
            .map(row_to_rule)
            .collect();

        let scope = Arc::new(ScopeGuard::new(CompiledScope::compile(&ScopeConfig {
            rules: rules.clone(),
        })?));

        tokio::spawn(async move {
            if let Err(e) = actor.run().await {
                tracing::error!("ingest actor exited: {e}");
            }
        });

        // If the trigram index has drifted from the exchange table (partial
        // migration, old build that mis-set `last_insert_rowid`, crash
        // mid-flush, …) search would return rows whose indexed text belongs
        // to different exchanges — hence the "why is this row matching 404?"
        // reports. Rebuild eagerly on startup when we detect the mismatch;
        // for an in-sync DB this is a single `SELECT COUNT(*)` and costs ~0.
        if let Err(e) = history.rebuild_fts_if_stale() {
            tracing::warn!(error = %e, "fts self-heal failed; search may return stale rows");
        }
        // SSRF guard is on by default; operators testing localhost / an
        // internal range opt in from Settings or the environment.
        let allow_private = NetworkSettings::load(&data_dir).effective();
        if allow_private {
            tracing::warn!("internal/loopback targets are permitted (SSRF guard relaxed)");
        }
        let send_engine = SendEngine::new(scope.clone())
            .allow_private_targets(allow_private)
            .with_sessions(session_manager.clone() as Arc<dyn artemis_sendengine::SessionHooks>);
        artemis_tools::ratelimit::restore(&history, send_engine.governor())?;
        let repeater = Arc::new(Repeater::new(send_engine.clone(), ingest.clone()));
        let intruder = Arc::new(IntruderStore::new());

        // One shared event bus lives on Artemis so the interceptor's
        // RequestIntercepted / RequestReleased events are published even when
        // no proxy is running (e.g. for unit tests that drive the interceptor
        // directly). When the proxy starts, it publishes onto its own
        // broadcaster and we wire it into the same Tauri emit path.
        let (event_bus, _) = broadcast::channel::<ProxyEvent>(16 * 1024);
        let interceptor = Arc::new(Interceptor::new(event_bus.clone()));

        // Hydrate interceptor rules + default action from the DB so behaviour
        // survives a restart. Unknown / missing rows fall back to empty +
        // "intercept", which matches the pre-rules behaviour.
        if let Ok(rows) = history.load_intercept_rules() {
            interceptor.set_rules(rows.into_iter().map(row_to_intercept_rule).collect());
        }
        if let Ok(s) = history.load_intercept_default() {
            interceptor.set_default_action(parse_default_action(&s));
        }
        // Hydrate match-and-replace rules.
        if let Ok(rows) = history.load_rewrite_rules() {
            let rules: Vec<artemis_proxy::RewriteRule> =
                rows.into_iter().map(row_to_rewrite_rule).collect();
            // A bad regex stored on disk shouldn't crash the app; log and skip.
            if let Err(e) = interceptor.set_rewrite_rules(rules) {
                tracing::warn!(error = %e, "rewrite_rules hydration failed; ignoring");
            }
        }

        // Build the scanner with the full built-in check catalogue and spawn
        // the passive driver so it observes proxy traffic from startup.
        let scanner = {
            let mut passive = artemis_scanner::PassiveRegistry::new();
            let mut active = artemis_scanner::ActiveRegistry::new();
            artemis_scanner_checks::register_all(&mut passive, &mut active);
            Arc::new(artemis_scanner::Scanner::new(
                history.clone(),
                findings.clone(),
                send_engine.clone(),
                passive,
                active,
            ))
        };
        scanner.spawn_passive(event_bus.subscribe());

        // Crawler: shares the send engine + ingest; persists to the
        // crawl store.
        let crawler = Arc::new(artemis_crawler::Crawler::with_store(
            send_engine.clone(),
            ingest.clone(),
            crawl_store.clone(),
        ));
        // OAST collaborator: honest default is the loopback-only fallback;
        // the operator switches to hosted/self-hosted via collaborator.configure.
        let collaborator = Arc::new(Mutex::new(
            artemis_collaborator::client_for(artemis_collaborator::CollabMode::LocalOnly).await?,
        ));

        Ok(Self {
            data_dir,
            pool: pool_for_export,
            root_ca,
            minter,
            scope,
            scope_rules: Arc::new(Mutex::new(rules)),
            ingest,
            history,
            repeater,
            send_engine,
            intruder,
            event_bus,
            interceptor,
            ws_frames,
            proxy: Arc::new(Mutex::new(None)),
            agent_store,
            findings,
            scanner,
            crawler,
            crawl_store,
            collaborator,
            collab_store,
            organizer,
            plugin_host: Arc::new(std::sync::OnceLock::new()),
            session_manager,
            session_store,
            scheduler,
        })
    }
}

pub type ArtemisState = Arc<Artemis>;

/// Environment variable that permits internal targets regardless of settings.
const ALLOW_PRIVATE_ENV: &str = "ARTEMIS_ALLOW_PRIVATE_TARGETS";

/// Operator network policy. Kept beside the project database rather than in it,
/// so importing someone else's workspace cannot relax the SSRF guard.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(crate) struct NetworkSettings {
    pub allow_private_targets: bool,
}

impl NetworkSettings {
    fn path(data_dir: &std::path::Path) -> PathBuf {
        data_dir.join("network.json")
    }

    /// Load the saved settings; missing or unreadable means the safe default.
    pub(crate) fn load(data_dir: &std::path::Path) -> Self {
        std::fs::read(Self::path(data_dir))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    pub(crate) fn save(&self, data_dir: &std::path::Path) -> Result<()> {
        std::fs::write(Self::path(data_dir), serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    /// Whether the environment forces internal targets on.
    pub(crate) fn locked_by_env() -> bool {
        env_flag(ALLOW_PRIVATE_ENV)
    }

    fn effective(&self) -> bool {
        self.allow_private_targets || Self::locked_by_env()
    }
}

/// Interpret an environment variable as a boolean flag: true when set to a
/// non-empty value other than `0`/`false`/`no`/`off` (case-insensitive).
fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            !(v.is_empty() || v == "0" || v == "false" || v == "no" || v == "off")
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_settings_default_to_deny_and_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!NetworkSettings::load(dir.path()).allow_private_targets);
        NetworkSettings {
            allow_private_targets: true,
        }
        .save(dir.path())
        .unwrap();
        assert!(NetworkSettings::load(dir.path()).allow_private_targets);
        std::fs::write(dir.path().join("network.json"), "junk").unwrap();
        assert!(!NetworkSettings::load(dir.path()).allow_private_targets);
    }

    #[tokio::test]
    async fn rate_limits_survive_a_restart() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let policy = artemis_sendengine::Policy {
            rate_per_sec: Some(5.0),
            concurrency: 2,
            ..Default::default()
        };
        {
            let app = Artemis::bootstrap(dir.path().to_path_buf()).await.unwrap();
            let gov = app.send_engine.governor();
            let set = |host, p| artemis_tools::ratelimit::set(&app.history, gov, host, p);
            set(Some("API.example.com"), policy).unwrap();
            set(Some("gone.example.com"), policy).unwrap();
            set(
                None,
                artemis_sendengine::Policy {
                    rate_per_sec: Some(20.0),
                    ..policy
                },
            )
            .unwrap();
            for bad in [0.0, -1.0, f64::NAN] {
                let p = artemis_sendengine::Policy {
                    rate_per_sec: Some(bad),
                    ..policy
                };
                assert!(set(None, p).is_err());
            }
            assert!(set(Some("https://example.com/"), policy).is_err());
            artemis_tools::ratelimit::clear(&app.history, gov, "gone.example.com").unwrap();
        }
        let app = Artemis::bootstrap(dir.path().to_path_buf()).await.unwrap();
        let gov = app.send_engine.governor();
        assert_eq!(gov.policy_for("api.example.com").rate_per_sec, Some(5.0));
        assert_eq!(gov.policy_for("api.example.com").concurrency, 2);
        assert_eq!(gov.policy_for("gone.example.com").rate_per_sec, Some(20.0));
    }

    #[tokio::test]
    async fn fresh_data_dir_starts_deny_all_and_stays_empty() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let app = Artemis::bootstrap(dir.path().to_path_buf()).await.unwrap();
        assert!(app.scope_rules.lock().is_empty());
        assert!(!app.scope.is_in_scope("http", "example.com", 80, "/"));
        assert!(app.history.load_scope_rules().unwrap().is_empty());
    }

    #[tokio::test]
    async fn scope_edits_keep_rules_added_elsewhere() {
        use crate::commands::{edit_scope, remove_scope_rule};
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let rule = |include, host: &str| ScopeRule {
            include,
            host_suffix: Some(host.into()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        };
        let app = Artemis::bootstrap(dir.path().to_path_buf()).await.unwrap();
        let add = |r: ScopeRule| {
            edit_scope(&app, |rules| {
                rules.push(r);
                Ok(())
            })
        };
        let (exclude, include, other) = (
            rule(false, "admin.example.com"),
            rule(true, "example.com"),
            rule(true, "other.com"),
        );

        // Arti and MCP clients write to the shared list directly.
        app.scope_rules.lock().push(exclude.clone());
        add(include.clone()).unwrap();
        add(other.clone()).unwrap();
        assert!(app.scope.is_in_scope("https", "example.com", 443, "/"));
        assert!(!app
            .scope
            .is_in_scope("https", "admin.example.com", 443, "/"));

        let remove_other = || edit_scope(&app, |rules| remove_scope_rule(rules, &other));
        let left = remove_other().unwrap();
        assert_eq!(left, [exclude, include]);
        assert_eq!(app.history.load_scope_rules().unwrap().len(), 2);

        // Failed edits leave the rules as they were.
        assert!(remove_other().is_err());
        assert!(add(ScopeRule {
            host_regex: Some("(".into()),
            ..rule(true, "bad.com")
        })
        .is_err());
        assert_eq!(*app.scope_rules.lock(), left);
    }
}
