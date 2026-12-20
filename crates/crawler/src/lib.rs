pub mod browser;
pub mod discovery;
pub mod frontier;
pub mod http_engine;
pub mod parse;
pub mod seed;
pub mod store;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use artemis_core::SessionId;
use artemis_history::IngestHandle;
use artemis_sendengine::SendEngine;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

pub use discovery::{Discovery, DiscoveryConfig, DiscoveryMode};
pub use frontier::{normalize_url_key, Frontier};
pub use parse::{parse_html, DiscoveredForm, ParsedPage};
pub use store::{CrawlNodeRow, CrawlRow, CrawlStore};

/// How a crawl fetches pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlMode {
    /// Static fetch loop over [`SendEngine`]. Fast, no browser. The default.
    Http,
    /// Headless-Chromium render loop (tier 2). Deferred — see [`browser`].
    Browser,
}

impl CrawlMode {
    /// Lowercase wire string stored in the `crawls.mode` column.
    pub fn as_str(self) -> &'static str {
        match self {
            CrawlMode::Http => "http",
            CrawlMode::Browser => "browser",
        }
    }
}

/// How a [`Discovered`] node was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    /// An `<a href>` link in rendered or static HTML.
    Link,
    /// An HTML `<form>` (action + method + fields).
    Form,
    /// A subresource: `<script src>`, `<link href>`, `<img src>`.
    Asset,
    /// An XHR/fetch call observed by the browser crawler (tier 2).
    Xhr,
    /// A same-origin path referenced as a string literal inside an inline
    /// `<script>` (tier 2). These are candidate endpoints a script *can* call
    /// but may not have fired during the render's network-settle window — the
    /// static parser never sees them because they live in JS source, not markup.
    Script,
    /// A path found by wordlist brute force in [`discovery`].
    Wordlist,
}

impl DiscoverySource {
    /// Lowercase wire string stored in the `crawl_nodes.via` column.
    pub fn as_str(self) -> &'static str {
        match self {
            DiscoverySource::Link => "link",
            DiscoverySource::Form => "form",
            DiscoverySource::Asset => "asset",
            DiscoverySource::Xhr => "xhr",
            DiscoverySource::Script => "script",
            DiscoverySource::Wordlist => "wordlist",
        }
    }
}

/// One node the crawler discovered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovered {
    /// Absolute URL of the node.
    pub url: String,
    /// `GET`, or `POST`/other for a discovered form.
    pub method: String,
    /// How it was found.
    pub via: DiscoverySource,
    /// Query + form field names — the scanner's candidate insertion points.
    pub params: Vec<String>,
    /// Form skeleton for a POST seed (urlencoded `k=&k2=` template), if any.
    pub body_template: Option<String>,
    /// Depth from the nearest seed (0 for a seed itself).
    pub depth: u32,
    /// Link into history, if the exchange was persisted.
    pub exchange_id: Option<String>,
}

/// Hard ceilings on a crawl. A crawl is never unbounded; whichever limit is
/// hit first ends the crawl.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlBudget {
    /// Maximum total fetches (requests actually sent through [`SendEngine`]).
    pub max_requests: u32,
    /// Wall-clock ceiling.
    pub max_duration: Duration,
    /// Maximum distinct pages enqueued for fetching.
    pub max_pages: u32,
}

impl Default for CrawlBudget {
    fn default() -> Self {
        Self {
            max_requests: 500,
            max_duration: Duration::from_secs(120),
            max_pages: 500,
        }
    }
}

/// Static auth headers attached to every crawl request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionRef {
    /// Extra request headers, as `(name, value)` pairs, injected verbatim.
    pub headers: Vec<(String, String)>,
}

/// Everything a crawl needs: seeds, mode, and the budget.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlConfig {
    /// Starting URLs. Must be in scope or they are dropped at the egress gate.
    pub seeds: Vec<String>,
    /// HTTP (tier 1) or Browser (tier 2, deferred).
    pub mode: CrawlMode,
    /// Hard ceilings.
    pub budget: CrawlBudget,
    /// Maximum link depth followed from a seed.
    pub max_depth: u32,
    /// Per-host concurrency cap.
    pub concurrency: u32,
    /// GET-submit discovered safe forms. POST/other forms are recorded as
    /// seeds but never auto-fired by the crawler.
    pub follow_forms: bool,
    /// Fetch and honour `robots.txt` advisorily. Scope is the only hard gate.
    pub respect_robots: bool,
    /// Optional static auth headers (plan-07 macro replay is additive).
    pub session: Option<SessionRef>,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            seeds: Vec::new(),
            mode: CrawlMode::Http,
            budget: CrawlBudget::default(),
            max_depth: 3,
            concurrency: 4,
            follow_forms: false,
            respect_robots: false,
            session: None,
        }
    }
}

/// Lifecycle of a crawl.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlState {
    Running,
    Done,
    Aborted,
}

impl CrawlState {
    /// Wire string stored in the `crawls.status` column.
    pub fn as_str(self) -> &'static str {
        match self {
            CrawlState::Running => "running",
            CrawlState::Done => "done",
            CrawlState::Aborted => "aborted",
        }
    }
}

/// A snapshot of a crawl's progress, for `crawler.status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlProgress {
    pub crawl_id: String,
    pub requests_sent: u32,
    pub pages_seen: u32,
    pub nodes_found: u32,
    pub state: CrawlState,
}

/// Shared, atomically-updated progress counters behind a [`CrawlHandle`].
#[derive(Debug)]
pub(crate) struct ProgressCell {
    pub crawl_id: String,
    pub requests_sent: AtomicU32,
    pub pages_seen: AtomicU32,
    pub nodes_found: AtomicU32,
    pub state: Mutex<CrawlState>,
}

impl ProgressCell {
    pub(crate) fn new(crawl_id: String) -> Arc<Self> {
        Arc::new(Self {
            crawl_id,
            requests_sent: AtomicU32::new(0),
            pages_seen: AtomicU32::new(0),
            nodes_found: AtomicU32::new(0),
            state: Mutex::new(CrawlState::Running),
        })
    }

    pub(crate) fn snapshot(&self) -> CrawlProgress {
        CrawlProgress {
            crawl_id: self.crawl_id.clone(),
            requests_sent: self.requests_sent.load(Ordering::Relaxed),
            pages_seen: self.pages_seen.load(Ordering::Relaxed),
            nodes_found: self.nodes_found.load(Ordering::Relaxed),
            state: *self.state.lock(),
        }
    }
}

/// A live handle to a running or finished crawl. Cheap to clone; poll
/// [`CrawlHandle::progress`] for `crawler.status`.
#[derive(Clone)]
pub struct CrawlHandle {
    pub(crate) cell: Arc<ProgressCell>,
}

impl CrawlHandle {
    /// The crawl's id (matches the `crawls.id` row).
    pub fn crawl_id(&self) -> &str {
        &self.cell.crawl_id
    }

    /// A progress snapshot.
    pub fn progress(&self) -> CrawlProgress {
        self.cell.snapshot()
    }
}

/// A finished crawl: its id, the discovered node set (the scanner-seed view),
/// and its final progress.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlResult {
    pub crawl_id: String,
    pub discovered: Vec<Discovered>,
    pub progress: CrawlProgress,
}

/// The HTTP crawler + content-discovery engine.
#[derive(Clone)]
pub struct Crawler {
    engine: SendEngine,
    ingest: IngestHandle,
    store: Option<CrawlStore>,
}

impl Crawler {
    /// A crawler without persistence (crawls run in-memory only).
    pub fn new(engine: SendEngine, ingest: IngestHandle) -> Self {
        Self {
            engine,
            ingest,
            store: None,
        }
    }

    /// A crawler that persists `crawls` / `crawl_nodes` rows to `store`.
    pub fn with_store(engine: SendEngine, ingest: IngestHandle, store: CrawlStore) -> Self {
        Self {
            engine,
            ingest,
            store: Some(store),
        }
    }

    pub(crate) fn engine(&self) -> &SendEngine {
        &self.engine
    }

    pub(crate) fn ingest(&self) -> &IngestHandle {
        &self.ingest
    }

    pub(crate) fn store(&self) -> Option<&CrawlStore> {
        self.store.as_ref()
    }

    /// Run a crawl to completion, returning the discovered node set.
    ///
    /// The `session` tag is used to label traffic as
    /// [`artemis_core::ToolSource::Crawler`]; pass [`None`] to mint a fresh id.
    pub async fn crawl(
        &self,
        config: CrawlConfig,
        session: Option<SessionId>,
    ) -> anyhow::Result<CrawlResult> {
        let session = session.unwrap_or_default();
        let cell = ProgressCell::new(uuid::Uuid::now_v7().to_string());
        self.crawl_inner(config, session, cell).await
    }

    /// Spawn a crawl on the current tokio runtime, returning a [`CrawlHandle`]
    /// for live progress and a [`tokio::task::JoinHandle`] for the result.
    pub fn start(
        &self,
        config: CrawlConfig,
        session: Option<SessionId>,
    ) -> (
        CrawlHandle,
        tokio::task::JoinHandle<anyhow::Result<CrawlResult>>,
    ) {
        let session = session.unwrap_or_default();
        let cell = ProgressCell::new(uuid::Uuid::now_v7().to_string());
        let handle = CrawlHandle { cell: cell.clone() };
        let this = self.clone();
        let join = tokio::spawn(async move { this.crawl_inner(config, session, cell).await });
        (handle, join)
    }

    async fn crawl_inner(
        &self,
        config: CrawlConfig,
        session: SessionId,
        cell: Arc<ProgressCell>,
    ) -> anyhow::Result<CrawlResult> {
        match config.mode {
            CrawlMode::Http => http_engine::run_http_crawl(self, config, session, cell).await,
            // The browser engine owns its own terminal state (Done/Aborted),
            // mirroring the HTTP engine. When the `browser` feature is off it
            // is a stub that marks the crawl aborted and returns an actionable
            // error.
            CrawlMode::Browser => browser::run_browser_crawl(self, config, session, cell).await,
        }
    }
}
