//! `quiver` — standalone MCP stdio server over the full Artemis
//! tool catalogue. Point your harness at this binary and it drives Artemis.
//!
//! Approval policy: launching this binary is implicit operator consent, so all
//! tiers are auto-granted. Per-call approval modals live only in the desktop
//! app's Tauri gateway.

use std::path::PathBuf;
use std::sync::Arc;

use artemis_audit::AuditWriter;
use artemis_capability_bus::{ArcGateway, AutoAllowGateway, ToolRegistry};
use artemis_history::{BlobStore, HistoryStore, IngestActor, WsFrameStore};
use artemis_intruder::IntruderStore;
use artemis_mcp_server::{run_stdio, BusAdapter};
use artemis_proxy::Interceptor;
use artemis_repeater::Repeater;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use artemis_tls_ca::{LeafMinter, RootCa};
use artemis_tools::{register_all, AppDeps};
use parking_lot::Mutex;
use tokio::sync::broadcast;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = parse_args();
    init_tracing(&args.log_level);
    tracing::info!(data_dir = %args.data_dir.display(), "quiver booting");

    // Rustls needs a crypto provider once per process.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let deps = Arc::new(bootstrap(args.data_dir.clone()).await?);
    let audit = AuditWriter::open(args.data_dir.join("artemis.audit.jsonl")).await?;
    let registry = build_stdio_registry();

    let gateway: ArcGateway = Arc::new(AutoAllowGateway);
    let adapter = BusAdapter::new(registry, deps, gateway, audit);

    tracing::info!("MCP stdio server ready; waiting for client");
    run_stdio(adapter).await?;
    tracing::info!("MCP stdio server exited cleanly");
    Ok(())
}

/// Tools withheld from the stdio-exposed catalogue.
///
/// An external MCP harness driving this binary over stdio is *untrusted*:
/// every tier is auto-approved (the operator launched the process, which is
/// the only consent), so a client that could widen scope or load a plugin
/// could then drive the traffic tools at arbitrary public hosts — unattended
/// SSRF. Scope over stdio is therefore configured ONLY out of band, via the
/// `ARTEMIS_SCOPE_SUFFIXES` env var, never over the wire.
///
/// We filter the scope-*mutating* tool (`scope.set`) and the plugin
/// loader/unloader out of the registry the stdio server dispatches. Because
/// the same registry backs both `tools/list` and `tools/call`, removing a
/// tool hides it from discovery *and* makes any direct call return
/// `NotFound`. `scope.get` and all read / traffic tools stay.
const STDIO_DENIED_TOOLS: &[&str] = &[
    "scope.set",
    "plugins.load",
    "plugins.unload",
    // Workspace bundle IO is an operator/desktop action, not something the
    // untrusted stdio agent should drive: `workspace.export`/`import` take an
    // unconfined host path and will write/clobber any file the user can write
    // (a planted file can even arm Tier-B plugins), so they are kept out of the
    // stdio catalogue entirely. `workspace.manifest` reads an arbitrary path too.
    "workspace.export",
    "workspace.import",
    "workspace.manifest",
];

/// Additional tools to withhold, named in the `ARTEMIS_STDIO_DENY_TOOLS` env
/// var (comma-separated, e.g. `intruder.launch,scanner.active_scan`).
///
/// This is the hook a guardrail harness uses to make a posture real: a "recon
/// only" engagement policy maps to a deny set that removes every active tool,
/// so the tool is *absent from the catalogue* rather than merely discouraged in
/// a prompt. Enforcement by absence — the client cannot call a tool that is not
/// there — is the same mechanism as the hardcoded set above, just configured
/// out of band at launch (never over the wire, like scope). An unknown name is
/// a harmless no-op. The baseline [`STDIO_DENIED_TOOLS`] always applies, so the
/// env var can only *narrow* the catalogue, never widen it.
fn env_denied_tools() -> Vec<String> {
    parse_denylist(std::env::var("ARTEMIS_STDIO_DENY_TOOLS").ok().as_deref())
}

/// Pure parser for the `ARTEMIS_STDIO_DENY_TOOLS` value, split out so it is
/// testable without mutating process env (which would race parallel tests).
fn parse_denylist(val: Option<&str>) -> Vec<String> {
    val.into_iter()
        .flat_map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Build the full tool catalogue, then strip the tools an untrusted stdio
/// client must not reach: the always-withheld [`STDIO_DENIED_TOOLS`] plus any
/// named in `ARTEMIS_STDIO_DENY_TOOLS` (see [`env_denied_tools`]).
fn build_stdio_registry() -> Arc<ToolRegistry<AppDeps>> {
    let registry: Arc<ToolRegistry<AppDeps>> = Arc::new(ToolRegistry::new());
    register_all(&registry);
    for tool in STDIO_DENIED_TOOLS {
        registry.remove(tool);
    }
    for tool in env_denied_tools() {
        registry.remove(&tool);
    }
    registry
}

struct Args {
    data_dir: PathBuf,
    log_level: String,
}

fn parse_args() -> Args {
    let mut data_dir: Option<PathBuf> = None;
    let mut log_level = std::env::var("ARTEMIS_LOG").unwrap_or_else(|_| "info".into());
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--data-dir" => {
                data_dir = it.next().map(PathBuf::from);
            }
            "--log-level" => {
                if let Some(v) = it.next() {
                    log_level = v;
                }
            }
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => {
                eprintln!("quiver: unknown arg {other}");
                print_help();
                std::process::exit(2);
            }
        }
    }
    Args {
        data_dir: data_dir.unwrap_or_else(default_data_dir),
        log_level,
    }
}

fn print_help() {
    eprintln!(
        "quiver — Artemis MCP server over stdio\n\n\
         FLAGS\n  \
             --data-dir DIR    project directory (default: platform-specific)\n  \
             --log-level LVL   tracing filter sent to stderr (default: info)\n  \
             -h, --help        show this message\n"
    );
}

fn default_data_dir() -> PathBuf {
    // Same convention artemis_tls_ca::default_data_dir would use; we re-derive
    // here to keep this binary free of platform-dir deps.
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".local/share/artemis-mcp")
    } else {
        PathBuf::from(".artemis-mcp")
    }
}

fn init_tracing(level: &str) {
    // All diagnostic output goes to STDERR — stdout is the MCP wire.
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

async fn bootstrap(data_dir: PathBuf) -> anyhow::Result<AppDeps> {
    let root_ca = Arc::new(RootCa::load_or_create(&data_dir)?);
    let minter = Arc::new(LeafMinter::new(root_ca.clone()));

    let db_path = data_dir.join("project.sqlite");
    let blob_root = data_dir.join("blobs");
    let (actor, ingest, pool) = IngestActor::open(db_path, blob_root.clone())?;
    let blobs = Arc::new(BlobStore::open(blob_root)?);
    let history = HistoryStore::new(pool.clone(), blobs.clone());
    let ws_frames = Arc::new(WsFrameStore::new(pool.clone(), blobs));
    let findings = artemis_history::FindingStore::new(pool.clone());
    let crawl_store = artemis_crawler::CrawlStore::new(pool.clone());
    let collab_store = artemis_collaborator::CollabStore::new(pool.clone());
    let organizer = artemis_history::Organizer::new(pool.clone());
    let session_store = artemis_sessions::SessionStore::new(pool.clone());
    let session_manager = std::sync::Arc::new(artemis_sessions::SessionManager::with_store(
        artemis_sessions::SessionStore::new(pool.clone()),
    ));
    session_manager.load_from_store()?;
    let scheduler = std::sync::Arc::new(artemis_scheduler::Scheduler::new(pool.clone()));

    tokio::spawn(async move {
        if let Err(e) = actor.run().await {
            tracing::error!(error = %e, "ingest actor exited with error");
        }
    });

    // Default scope: DENY-ALL. An external MCP harness gets the full tool
    // catalogue with every tier auto-approved, so shipping an allow-all scope
    // would be unattended SSRF. Operators authorise hosts at launch with
    // ARTEMIS_SCOPE_SUFFIXES (comma-separated host suffixes, e.g.
    // "example.com,staging.example.net").
    let rules: Vec<ScopeRule> = std::env::var("ARTEMIS_SCOPE_SUFFIXES")
        .ok()
        .into_iter()
        .flat_map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| ScopeRule {
                    include: true,
                    host_suffix: Some(s.to_string()),
                    host_regex: None,
                    path_prefix: None,
                    https_only: false,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    if rules.is_empty() {
        eprintln!(
            "quiver: scope is empty, so tools that send traffic refuse every host. \
             Set ARTEMIS_SCOPE_SUFFIXES (for example \"example.com,example.net\") \
             and restart quiver."
        );
    }
    let compiled = CompiledScope::compile(&ScopeConfig {
        rules: rules.clone(),
    })?;
    let scope = Arc::new(ScopeGuard::new(compiled));

    let allow_private = matches!(
        std::env::var("ARTEMIS_ALLOW_PRIVATE_TARGETS").ok().as_deref(),
        Some(v) if !v.is_empty() && v != "0" && v != "false"
    );
    let send_engine = SendEngine::new(scope.clone())
        .allow_private_targets(allow_private)
        .with_sessions(session_manager.clone());
    artemis_tools::ratelimit::restore(&history, send_engine.governor())?;
    let repeater = Arc::new(Repeater::new(send_engine.clone(), ingest.clone()));
    let intruder = Arc::new(IntruderStore::new());
    let (event_tx, _) = broadcast::channel(1024);
    let interceptor = Arc::new(Interceptor::new(event_tx.clone()));

    // Scanner with the full built-in check catalogue; passive driver observes
    // the event bus (though the stdio harness has no proxy running by default).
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
    scanner.spawn_passive(event_tx.subscribe());

    let crawler = Arc::new(artemis_crawler::Crawler::with_store(
        send_engine.clone(),
        ingest.clone(),
        crawl_store.clone(),
    ));
    let collaborator = Arc::new(Mutex::new(
        artemis_collaborator::client_for(artemis_collaborator::CollabMode::LocalOnly).await?,
    ));

    Ok(AppDeps {
        root_ca,
        minter,
        scope,
        scope_rules: Arc::new(Mutex::new(rules)),
        ingest,
        history,
        repeater,
        send_engine,
        intruder,
        event_bus: event_tx,
        interceptor,
        ws_frames,
        findings,
        scanner,
        crawler,
        crawl_store,
        collaborator,
        collab_store,
        organizer,
        plugin_host: std::sync::Arc::new(std::sync::OnceLock::new()),
        session_manager,
        session_store,
        scheduler,
        proxy: Arc::new(Mutex::new(None)),
        pool,
        data_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn stdio_registry_withholds_scope_mutation_and_plugin_loading() {
        let reg = build_stdio_registry();
        let names: HashSet<&str> = reg.list().iter().map(|i| i.name).collect();

        // Scope-mutating + plugin-loading tools must be absent from both the
        // discovery list and (therefore) the dispatch path.
        assert!(!names.contains("scope.set"), "scope.set must be withheld");
        assert!(!reg.contains("scope.set"), "scope.set must not dispatch");
        assert!(
            !names.contains("plugins.load"),
            "plugins.load must be withheld"
        );
        assert!(!reg.contains("plugins.load"));
        assert!(
            !names.contains("plugins.unload"),
            "plugins.unload must be withheld"
        );
        assert!(!reg.contains("plugins.unload"));

        // Read-only scope + representative read / traffic tools must remain.
        assert!(names.contains("scope.get"), "scope.get must remain");
        assert!(reg.contains("scope.get"));
        assert!(
            names.contains("proxy.list_requests"),
            "read tools must remain"
        );
        assert!(names.contains("repeater.send"), "traffic tools must remain");
        assert!(names.contains("plugins.list"), "plugins.list must remain");
    }

    #[test]
    fn env_denylist_parses_comma_separated_with_trimming() {
        assert_eq!(parse_denylist(None), Vec::<String>::new());
        assert_eq!(parse_denylist(Some("")), Vec::<String>::new());
        assert_eq!(
            parse_denylist(Some(" intruder.launch , scanner.active_scan ,, ")),
            vec![
                "intruder.launch".to_string(),
                "scanner.active_scan".to_string()
            ]
        );
    }

    #[test]
    fn env_denylist_removal_narrows_catalogue() {
        // Removing a tool by name must hide it from discovery AND dispatch,
        // exactly like the hardcoded set, so a "recon" posture's deny list is
        // real enforcement by absence.
        let reg: Arc<ToolRegistry<AppDeps>> = Arc::new(ToolRegistry::new());
        register_all(&reg);
        assert!(
            reg.contains("intruder.launch"),
            "precondition: tool present"
        );
        for tool in parse_denylist(Some("intruder.launch,scanner.active_scan")) {
            reg.remove(&tool);
        }
        let names: HashSet<&str> = reg.list().iter().map(|i| i.name).collect();
        assert!(
            !names.contains("intruder.launch"),
            "denied tool hidden from list"
        );
        assert!(
            !reg.contains("intruder.launch"),
            "denied tool refuses dispatch"
        );
        assert!(!names.contains("scanner.active_scan"));
        // Unrelated tools remain.
        assert!(names.contains("repeater.send"));
    }
}
