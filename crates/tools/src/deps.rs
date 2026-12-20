//! The per-process runtime handle every tool handler receives as its
//! `ToolCtx::state`. Defined here rather than in `ipc` to avoid a dependency
//! cycle; mirrors the field layout of `ipc::Artemis` so the two can share Arcs.

use std::sync::Arc;

use artemis_core::ProxyEvent;
use artemis_history::{FindingStore, HistoryStore, IngestHandle, WsFrameStore};
use artemis_intruder::IntruderStore;
use artemis_proxy::{Interceptor, ProxyHandle};
use artemis_repeater::Repeater;
use artemis_scope::{ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use artemis_tls_ca::{LeafMinter, RootCa};
use parking_lot::Mutex;
use tokio::sync::broadcast;

/// Facade over the Artemis runtime that every tool handler reads from.
pub struct AppDeps {
    pub root_ca: Arc<RootCa>,
    pub minter: Arc<LeafMinter>,
    pub scope: Arc<ScopeGuard>,
    /// Source-of-truth list of user rules. The compiled `scope` above is
    /// derived from this; both are kept so the UI can display + edit.
    /// `Arc<Mutex<...>>` so a live `Artemis` runtime and an `AppDeps`
    /// built from it (see `ipc::mcp::appdeps_from_artemis`) share one
    /// list — a GUI edit and an MCP `scope.set` write to the same slot.
    pub scope_rules: Arc<Mutex<Vec<ScopeRule>>>,
    pub ingest: IngestHandle,
    pub history: HistoryStore,
    pub repeater: Arc<Repeater>,
    pub send_engine: SendEngine,
    pub intruder: Arc<IntruderStore>,
    pub event_bus: broadcast::Sender<ProxyEvent>,
    pub interceptor: Arc<Interceptor>,
    pub ws_frames: Arc<WsFrameStore>,
    /// Security findings store. Shared over the same SQLite pool
    /// as `history`; scanner, agent, plugins, and the UI all read/write it.
    pub findings: FindingStore,
    /// Passive + active vulnerability scanner. Holds the check
    /// registries and drives scans; writes into `findings`.
    pub scanner: Arc<artemis_scanner::Scanner>,
    /// HTTP crawler + content discovery.
    pub crawler: Arc<artemis_crawler::Crawler>,
    /// Crawl persistence (`crawls`/`crawl_nodes`), for `crawler.status`.
    pub crawl_store: artemis_crawler::CrawlStore,
    /// OAST collaborator client. `Mutex` so `collaborator.configure`
    /// can swap the active client (e.g. local → self-hosted).
    pub collaborator: Arc<Mutex<Arc<dyn artemis_collaborator::CollabClient>>>,
    /// OAST payload + interaction persistence.
    pub collab_store: artemis_collaborator::CollabStore,
    /// Organizer shelf: shelved exchanges/findings.
    pub organizer: artemis_history::Organizer,
    /// Plugin host. Set after the `ToolRegistry` exists (the host
    /// holds a handle to it), so it's a `OnceLock`; the same cell is shared by
    /// every `AppDeps` built from one `Artemis`. `None`/unset in headless test
    /// harnesses, where `plugins.*` degrade gracefully.
    pub plugin_host: Arc<std::sync::OnceLock<Arc<artemis_plugins_host::PluginHost<AppDeps>>>>,
    /// Session-handling manager: macros + rules + cookie jars.
    /// Also attached to `send_engine` as the `SessionHooks` implementation.
    pub session_manager: Arc<artemis_sessions::SessionManager>,
    /// Session/macro persistence (v12).
    pub session_store: artemis_sessions::SessionStore,
    /// Cron scheduler for recurring scans/crawls.
    pub scheduler: Arc<artemis_scheduler::Scheduler>,
    /// `Some` while the proxy listener is running, `None` otherwise.
    /// `Arc<Mutex<...>>` for the same shared-state reason as
    /// `scope_rules` — see its doc.
    pub proxy: Arc<Mutex<Option<ProxyHandle>>>,
    /// Shared SQLite pool, used by `workspace.export` to take a consistent
    /// `VACUUM INTO` snapshot of the live DB. Cloned from `ipc::Artemis.pool`
    /// so the bus sees the same database the GUI writes.
    pub pool: artemis_history::SqlitePool,
    /// On-disk workspace home (CA, SQLite db, `blobs/`, audit log). Needed by
    /// the `workspace.*` tools to locate blobs + audit when exporting.
    pub data_dir: std::path::PathBuf,
}

impl AppDeps {
    /// The out-of-band channel for an active scan. Take it once per scan, so a
    /// `collaborator.configure` part way through cannot split minting and
    /// polling across two clients.
    pub fn oast(&self) -> artemis_scanner::OastConfig {
        artemis_scanner::OastConfig {
            client: self.collaborator.lock().clone(),
            store: self.collab_store.clone(),
        }
    }

    /// A handle to the agent persistence (sessions, messages, hash-chained
    /// audit, working memory), built over the shared SQLite `pool` this
    /// `AppDeps` already carries.
    pub fn agent_store(&self) -> artemis_history::AgentStore {
        artemis_history::AgentStore::from_pool(self.pool.clone())
    }
}
