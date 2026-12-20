//! `crawler.*` + `discovery.run` tools.
//!
//! Thin bus wrappers over [`artemis_crawler`]. `crawler.start` and
//! `discovery.run` are **High** tier (network-heavy; browser JS / high
//! request volume) and so are approval-gated; `crawler.status` is Low.

use std::time::Duration;

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_crawler::{
    CrawlBudget, CrawlConfig, CrawlMode, Discovered, Discovery, DiscoveryConfig, DiscoveryMode,
};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

/// One discovered node on the wire.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DiscoveredIO {
    pub url: String,
    pub method: String,
    pub via: String,
    pub params: Vec<String>,
    pub depth: u32,
    pub exchange_id: Option<String>,
}

impl From<Discovered> for DiscoveredIO {
    fn from(d: Discovered) -> Self {
        DiscoveredIO {
            url: d.url,
            method: d.method,
            via: d.via.as_str().to_string(),
            params: d.params,
            depth: d.depth,
            exchange_id: d.exchange_id,
        }
    }
}

// ---------------------------------------------------------------------------
// crawler.start
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CrawlerStartArgs {
    /// Starting URLs (must be in scope; out-of-scope links are dropped).
    pub seeds: Vec<String>,
    /// "http" (default) or "browser" (tier-2 headless/JS crawl that renders
    /// SPAs and captures runtime + script-referenced endpoints; requires a
    /// Chromium binary via ARTEMIS_CHROMIUM or a Playwright install).
    #[serde(default)]
    pub mode: Option<String>,
    /// Total fetch ceiling (default 500).
    #[serde(default)]
    pub max_requests: Option<u32>,
    /// Page ceiling (default 500).
    #[serde(default)]
    pub max_pages: Option<u32>,
    /// Max link depth (default 8).
    #[serde(default)]
    pub max_depth: Option<u32>,
    /// Per-host concurrency (default 8).
    #[serde(default)]
    pub concurrency: Option<u32>,
    /// Auto-submit safe GET forms (default false).
    #[serde(default)]
    pub follow_forms: Option<bool>,
    /// Hard wall-clock ceiling in seconds (default 120).
    #[serde(default)]
    pub max_seconds: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CrawlerStartOut {
    pub crawl_id: String,
    pub requests_sent: u32,
    pub pages_seen: u32,
    pub nodes_found: u32,
    pub state: String,
    pub nodes: Vec<DiscoveredIO>,
}

pub struct CrawlerStart;

#[async_trait]
impl ToolHandler<AppDeps> for CrawlerStart {
    fn name(&self) -> &'static str {
        "crawler.start"
    }
    fn description(&self) -> &'static str {
        "Crawl from seed URLs (scope-gated), discovering links, forms, and assets as scanner seeds and Site-map nodes. Network-heavy."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = CrawlerStartArgs;
    type Output = CrawlerStartOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let mode = match args.mode.as_deref() {
            None | Some("http") => CrawlMode::Http,
            Some("browser") => CrawlMode::Browser,
            Some(other) => {
                return Err(ToolError::internal(format!(
                    "invalid crawl mode {other:?} (expected http | browser)"
                )))
            }
        };
        let mut budget = CrawlBudget::default();
        if let Some(v) = args.max_requests {
            budget.max_requests = v;
        }
        if let Some(v) = args.max_pages {
            budget.max_pages = v;
        }
        if let Some(s) = args.max_seconds {
            budget.max_duration = Duration::from_secs(s);
        }
        let mut config = CrawlConfig {
            seeds: args.seeds,
            mode,
            budget,
            ..Default::default()
        };
        if let Some(v) = args.max_depth {
            config.max_depth = v;
        }
        if let Some(v) = args.concurrency {
            config.concurrency = v;
        }
        if let Some(v) = args.follow_forms {
            config.follow_forms = v;
        }

        let result = ctx
            .state
            .crawler
            .crawl(config, None)
            .await
            .map_err(|e| ToolError::internal(format!("crawler.start: {e}")))?;

        Ok(CrawlerStartOut {
            crawl_id: result.crawl_id,
            requests_sent: result.progress.requests_sent,
            pages_seen: result.progress.pages_seen,
            nodes_found: result.progress.nodes_found,
            state: result.progress.state.as_str().to_string(),
            nodes: result
                .discovered
                .into_iter()
                .map(DiscoveredIO::from)
                .collect(),
        })
    }
}

// ---------------------------------------------------------------------------
// crawler.status
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CrawlerStatusArgs {
    pub crawl_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CrawlerStatusOut {
    pub crawl_id: String,
    pub mode: String,
    pub status: String,
    pub requests_sent: u32,
    pub pages_seen: u32,
    pub nodes: usize,
}

pub struct CrawlerStatus;

#[async_trait]
impl ToolHandler<AppDeps> for CrawlerStatus {
    fn name(&self) -> &'static str {
        "crawler.status"
    }
    fn description(&self) -> &'static str {
        "Progress of a crawl by id: mode, state, requests sent, pages seen, node count."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = CrawlerStatusArgs;
    type Output = CrawlerStatusOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let row = ctx
            .state
            .crawl_store
            .get_crawl(&args.crawl_id)
            .map_err(|e| ToolError::internal(format!("crawler.status: {e}")))?
            .ok_or_else(|| ToolError::internal(format!("no crawl with id {}", args.crawl_id)))?;
        let nodes = ctx
            .state
            .crawl_store
            .list_nodes(&args.crawl_id)
            .map(|n| n.len())
            .unwrap_or(0);
        Ok(CrawlerStatusOut {
            crawl_id: row.id,
            mode: row.mode,
            status: row.status,
            requests_sent: row.requests_sent,
            pages_seen: row.pages_seen,
            nodes,
        })
    }
}

// ---------------------------------------------------------------------------
// discovery.run
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DiscoveryRunArgs {
    /// Base URL; its origin is the brute-force target.
    pub base: String,
    /// Wordlist entries (path segments, or host labels in vhost mode).
    pub words: Vec<String>,
    /// Optional extensions to also try per word, e.g. [".php", ".bak"].
    #[serde(default)]
    pub extensions: Vec<String>,
    /// "path" (default) or "vhost".
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct DiscoveryRunOut {
    pub hits: Vec<DiscoveredIO>,
}

pub struct DiscoveryRun;

#[async_trait]
impl ToolHandler<AppDeps> for DiscoveryRun {
    fn name(&self) -> &'static str {
        "discovery.run"
    }
    fn description(&self) -> &'static str {
        "Wordlist path/vhost brute force against a base URL to find unlinked endpoints (scope-gated). High request volume."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = DiscoveryRunArgs;
    type Output = DiscoveryRunOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let mode = match args.mode.as_deref() {
            None | Some("path") => DiscoveryMode::Path,
            Some("vhost") => DiscoveryMode::Vhost,
            Some(other) => {
                return Err(ToolError::internal(format!(
                    "invalid discovery mode {other:?} (expected path | vhost)"
                )))
            }
        };
        let config = DiscoveryConfig {
            base: args.base,
            words: args.words,
            extensions: args.extensions,
            mode,
            ..Default::default()
        };
        let discovery =
            Discovery::with_ingest(ctx.state.send_engine.clone(), ctx.state.ingest.clone());
        let hits = discovery
            .run(config, None)
            .await
            .map_err(|e| ToolError::internal(format!("discovery.run: {e}")))?;
        Ok(DiscoveryRunOut {
            hits: hits.into_iter().map(DiscoveredIO::from).collect(),
        })
    }
}
