//! Tier-2 headless-Chromium crawler for JS-heavy pages/SPAs the static HTTP
//! crawler can't see. Gated behind the off-by-default `browser` cargo feature
//! (it pulls in chromiumoxide); a default build compiles only the stub below.
//!
//! Security caveat: the browser navigates Chromium directly rather than through
//! the Artemis proxy, gating each navigation URL through
//! [`ScopeGuard`](artemis_scope::ScopeGuard) before loading. Subresources
//! (images, XHR bodies) are therefore not individually persisted or
//! SSRF-checked — only the navigated document is.

/// Default path for Chromium in the Artemis container. Overridable via the
/// `ARTEMIS_CHROMIUM` env var; falls back to a Playwright install or `$PATH`.
pub const DEFAULT_CHROMIUM_PATH: &str = "/opt/pw-browsers/chromium";

/// Env var naming the Chromium binary to launch (highest priority).
pub const CHROMIUM_ENV: &str = "ARTEMIS_CHROMIUM";

use crate::{CrawlConfig, CrawlResult, Crawler, ProgressCell};
use artemis_core::SessionId;
use artemis_scope::ScopeGuard;
use std::sync::Arc;
use url::Url;

/// The [`CrawlMode::Browser`](crate::CrawlMode::Browser) entry point (stub when
/// the `browser` feature is off).
#[cfg(not(feature = "browser"))]
pub(crate) async fn run_browser_crawl(
    _crawler: &Crawler,
    _config: CrawlConfig,
    _session: SessionId,
    cell: Arc<ProgressCell>,
) -> anyhow::Result<CrawlResult> {
    *cell.state.lock() = crate::CrawlState::Aborted;
    anyhow::bail!(
        "browser crawl requires the `browser` cargo feature, which is off by \
         default (it pulls in chromiumoxide). Rebuild artemis-crawler with \
         `--features browser` and make a Chromium binary available (set \
         {CHROMIUM_ENV}=/path/to/chrome, install one at {DEFAULT_CHROMIUM_PATH}, \
         or `playwright install chromium`). Until then use CrawlMode::Http."
    )
}

#[cfg(feature = "browser")]
pub(crate) async fn run_browser_crawl(
    crawler: &Crawler,
    config: CrawlConfig,
    session: SessionId,
    cell: Arc<ProgressCell>,
) -> anyhow::Result<CrawlResult> {
    imp::run(crawler, config, session, cell).await
}

/// Locate a Chromium binary without ever downloading one. Exposed (not just
/// `imp`-private) so a build without the feature can still name the binary in
/// diagnostics, and so tests can probe availability.
pub fn find_chromium() -> anyhow::Result<std::path::PathBuf> {
    use std::path::{Path, PathBuf};

    // 1. Explicit override.
    if let Ok(p) = std::env::var(CHROMIUM_ENV) {
        let path = PathBuf::from(&p);
        if path.is_file() {
            return Ok(path);
        }
    }

    // 2. The container's default install path.
    let default = Path::new(DEFAULT_CHROMIUM_PATH);
    if default.is_file() {
        return Ok(default.to_path_buf());
    }

    // 3. A Playwright-installed chromium / chromium_headless_shell. Playwright
    //    unpacks into ~/.cache/ms-playwright/<pkg>-<rev>/chrome-linux/{chrome,
    //    headless_shell}; we scan that directory rather than glob a crate in.
    if let Some(home) = std::env::var_os("HOME") {
        let pw = Path::new(&home).join(".cache/ms-playwright");
        if let Ok(entries) = std::fs::read_dir(&pw) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !name.starts_with("chromium") {
                    continue;
                }
                for leaf in [
                    "chrome-linux/headless_shell",
                    "chrome-linux/chrome",
                    "chrome-headless-shell-linux64/chrome-headless-shell",
                ] {
                    let cand = entry.path().join(leaf);
                    if cand.is_file() {
                        return Ok(cand);
                    }
                }
            }
        }
    }

    // 4. Common names on $PATH.
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in [
                "chromium",
                "chromium-browser",
                "chromium_headless_shell",
                "chrome-headless-shell",
                "headless_shell",
                "google-chrome",
                "google-chrome-stable",
            ] {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Ok(cand);
                }
            }
        }
    }

    anyhow::bail!(
        "no Chromium binary found for the browser crawler. Tried ${CHROMIUM_ENV}, \
         {DEFAULT_CHROMIUM_PATH}, ~/.cache/ms-playwright/chromium*, and $PATH \
         (chromium, chromium-browser, google-chrome, headless_shell). Install \
         one (`playwright install chromium`) or set {CHROMIUM_ENV} to its path."
    )
}

/// Whether `url` is in scope for navigation or emission. Mirrors the tuple the
/// SendEngine egress gate checks (scheme, host, port, path).
///
/// Exposed (not just `imp`-private) so the browser-independent scope-filter
/// logic can be unit-tested without launching a browser, and so a default
/// build can reuse it. This is the browser crawler's stand-in for the egress
/// check the HTTP crawler gets for free inside the engine.
pub fn in_scope(scope: &ScopeGuard, url: &Url) -> bool {
    let host = url.host_str().unwrap_or("");
    let port = url.port_or_known_default().unwrap_or(0);
    scope.is_in_scope(url.scheme(), host, port, url.path())
}

/// Scan the inline `<script>` elements of a rendered document for path
/// references — quoted string literals that look like a URL path or an
/// absolute URL. These are candidate endpoints the page's JavaScript can reach
/// but that may never have fired as a network request during the render's
/// settle window, and that the static HTML parser cannot see because they live
/// in JS source rather than in markup.
///
/// Browser-independent: a pure function of the captured HTML, so it is
/// unit-tested without launching Chromium. The caller resolves scope — this
/// function only resolves, reduces to http(s), strips fragments, and dedupes.
///
/// Extraction is deliberately conservative to keep scanner noise down. A string
/// literal qualifies only when it is
/// * a root-absolute path beginning with a single `/` (not `//`, which is a
///   protocol-relative URL to another host and is handled as an absolute URL
///   only when it carries a scheme), or
/// * an absolute `http://` / `https://` URL.
///
/// Literals carrying whitespace or a `${…}` template interpolation are dropped
/// (they are never a real, fixed request path). Content types and MIME strings
/// such as `"text/html"` do not start with `/`, so they are excluded naturally.
pub fn extract_script_paths(base: &Url, html: &str) -> Vec<Url> {
    use scraper::{Html, Selector};

    let doc = Html::parse_document(html);
    // Inline scripts only: a `<script src>` has no body here, and its URL is
    // already captured as an Asset by the DOM parser.
    let sel = Selector::parse("script").expect("static selector");

    let mut out: Vec<Url> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for el in doc.select(&sel) {
        if el.value().attr("src").is_some() {
            continue;
        }
        let text: String = el.text().collect();
        for lit in string_literals(&text) {
            if let Some(url) = resolve_script_path(base, lit) {
                if seen.insert(url.as_str().to_string()) {
                    out.push(url);
                }
            }
        }
    }
    out
}

/// Pull the inner contents of every `'…'`, `"…"`, and `` `…` `` string literal
/// out of a chunk of JS source. A hand-rolled scanner (no regex dependency);
/// it honours backslash escapes and never panics on multi-byte input because
/// the inner slice is taken with [`str::get`], which returns `None` on a
/// non-char boundary.
fn string_literals(src: &str) -> Vec<&str> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'"' || c == b'\'' || c == b'`' {
            let quote = c;
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() {
                let b = bytes[j];
                if b == b'\\' {
                    j += 2; // skip the escaped byte
                    continue;
                }
                if b == quote {
                    break;
                }
                j += 1;
            }
            let end = j.min(bytes.len());
            if let Some(s) = src.get(start..end) {
                out.push(s);
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// Resolve one string literal to an in-page path/URL, or drop it.
fn resolve_script_path(base: &Url, lit: &str) -> Option<Url> {
    let lit = lit.trim();
    if lit.len() < 2 {
        return None;
    }
    // A fixed request path never contains whitespace or a template hole.
    if lit.contains(char::is_whitespace) || lit.contains("${") {
        return None;
    }
    let lower = lit.to_ascii_lowercase();
    let is_abs_url = lower.starts_with("http://") || lower.starts_with("https://");
    // Root-absolute path, but not "//host" (protocol-relative to another host).
    let is_abs_path = lit.starts_with('/') && !lit.starts_with("//");
    if !is_abs_url && !is_abs_path {
        return None;
    }
    let mut u = base.join(lit).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    u.set_fragment(None);
    Some(u)
}

#[cfg(feature = "browser")]
mod imp {
    use super::find_chromium;
    use crate::frontier::{Frontier, QueuedUrl};
    use crate::http_engine::{query_params, record_node, tag_exchange};
    use crate::parse::{parse_html, ParsedPage};
    use crate::store::CrawlStore;
    use crate::{
        CrawlConfig, CrawlResult, CrawlState, Crawler, Discovered, DiscoverySource, ProgressCell,
    };
    use artemis_core::{ExchangeId, SessionId};
    use artemis_history::{IngestHandle, IngestRecord};
    use artemis_scope::ScopeGuard;
    use bytes::Bytes;
    use chromiumoxide::browser::{Browser, BrowserConfig};
    use chromiumoxide::cdp::browser_protocol::network::{EventRequestWillBeSent, ResourceType};
    use futures::StreamExt;
    use parking_lot::Mutex;
    use std::collections::HashSet;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::task::JoinSet;
    use url::Url;

    /// Hard ceiling on a single navigation (load + render).
    const NAV_TIMEOUT: Duration = Duration::from_secs(20);
    /// After the load event, how long to let the page settle so late
    /// XHR/fetch calls fire before we snapshot the DOM and drain events.
    const NETWORK_SETTLE: Duration = Duration::from_millis(600);
    /// Politeness pause between navigations on a single worker.
    const POLITENESS: Duration = Duration::from_millis(100);

    /// The outcome of rendering one URL, handed back to the driver.
    struct RenderOutcome {
        queued: QueuedUrl,
        /// `Some` when the page rendered and we captured its DOM.
        rendered: Option<Rendered>,
    }

    struct Rendered {
        exchange_id: String,
        parsed: ParsedPage,
        /// (method, url) for each XHR/fetch the page issued.
        xhr: Vec<(String, String)>,
        /// Same-origin path references scraped from inline `<script>` bodies —
        /// endpoints the JS can call that never fired during the settle window.
        script_paths: Vec<Url>,
    }

    pub(crate) async fn run(
        crawler: &Crawler,
        config: CrawlConfig,
        session: SessionId,
        cell: Arc<ProgressCell>,
    ) -> anyhow::Result<CrawlResult> {
        let crawl_id = cell.crawl_id.clone();
        let ingest = crawler.ingest().clone();
        let store = crawler.store().cloned();
        // The browser navigates directly, so it gates URLs itself against the
        // same ScopeGuard the SendEngine enforces at its egress.
        let scope = crawler.engine().scope().clone();

        if let Some(store) = &store {
            let budget_json = serde_json::to_string(&config.budget).unwrap_or_default();
            if let Err(e) = store.create_crawl(&crawl_id, config.mode, &config.seeds, &budget_json)
            {
                tracing::warn!(error = %e, "browser crawler: create_crawl failed");
            }
        }

        // Launch Chromium up front; a missing binary fails the whole crawl
        // with an actionable error rather than silently producing nothing.
        let chromium = find_chromium()?;
        let browser_config = BrowserConfig::builder()
            .chrome_executable(&chromium)
            .no_sandbox()
            .new_headless_mode()
            // Small /dev/shm (containers, WSL) otherwise crashes the renderer.
            .arg("--disable-dev-shm-usage")
            .build()
            .map_err(|e| anyhow::anyhow!("invalid Chromium launch config: {e}"))?;
        let (browser, mut handler) = Browser::launch(browser_config)
            .await
            .map_err(|e| anyhow::anyhow!("failed to launch Chromium at {chromium:?}: {e}"))?;
        // The handler future drives the CDP connection; it must be polled for
        // the browser to make progress. Abort it when the crawl ends.
        let handler_task = tokio::spawn(async move {
            while let Some(h) = handler.next().await {
                if h.is_err() {
                    break;
                }
            }
        });
        let browser = Arc::new(browser);

        let frontier = Arc::new(Mutex::new(Frontier::new(&config.budget, config.max_depth)));
        let discovered: Arc<Mutex<Vec<Discovered>>> = Arc::new(Mutex::new(Vec::new()));
        let node_keys: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

        // Seed the frontier + record each seed as a depth-0 Link node.
        {
            let mut f = frontier.lock();
            for raw in &config.seeds {
                match Url::parse(raw) {
                    Ok(url) => {
                        if f.enqueue(url.clone(), 0) {
                            record_node(
                                &discovered,
                                &node_keys,
                                Discovered {
                                    url: url.to_string(),
                                    method: "GET".into(),
                                    via: DiscoverySource::Link,
                                    params: query_params(&url),
                                    body_template: None,
                                    depth: 0,
                                    exchange_id: None,
                                },
                                &cell,
                            );
                        }
                    }
                    Err(e) => tracing::warn!(seed = %raw, error = %e, "browser crawler: bad seed"),
                }
            }
        }

        let concurrency = config.concurrency.max(1) as usize;
        let deadline = Instant::now() + config.budget.max_duration;
        let mut aborted = false;
        let mut join: JoinSet<RenderOutcome> = JoinSet::new();

        let crawl_result = async {
            loop {
                if Instant::now() >= deadline {
                    frontier.lock().clear();
                    aborted = true;
                }

                while join.len() < concurrency {
                    let next = {
                        let mut f = frontier.lock();
                        if !f.can_request() {
                            f.clear();
                            None
                        } else {
                            match f.pop() {
                                Some(q) => {
                                    let _ = f.take_request();
                                    Some(q)
                                }
                                None => None,
                            }
                        }
                    };
                    let Some(queued) = next else { break };

                    let browser = browser.clone();
                    let scope = scope.clone();
                    let ingest = ingest.clone();
                    let cell = cell.clone();
                    join.spawn(async move {
                        render_one(&browser, &scope, &ingest, session, queued, &cell).await
                    });
                }

                if join.is_empty() {
                    break;
                }

                if let Some(res) = join.join_next().await {
                    match res {
                        Ok(outcome) => {
                            harvest(outcome, &frontier, &discovered, &node_keys, &scope, &cell);
                            if let Some(store) = &store {
                                let p = cell.snapshot();
                                let _ =
                                    store.update_progress(&crawl_id, p.requests_sent, p.pages_seen);
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "browser crawler: worker failed"),
                    }
                }
            }
        };
        crawl_result.await;

        // Tear the browser down cleanly, then stop the handler.
        if let Ok(mut b) = Arc::try_unwrap(browser) {
            let _ = b.close().await;
        }
        handler_task.abort();

        let final_state = if aborted {
            CrawlState::Aborted
        } else {
            CrawlState::Done
        };
        *cell.state.lock() = final_state;

        let discovered = Arc::try_unwrap(discovered)
            .map(Mutex::into_inner)
            .unwrap_or_else(|arc| arc.lock().clone());

        persist(store.as_ref(), &crawl_id, &discovered, &cell, final_state);

        Ok(CrawlResult {
            crawl_id,
            discovered,
            progress: cell.snapshot(),
        })
    }

    /// Render one URL in a fresh tab: scope-gate, navigate, settle, snapshot the
    /// DOM, capture XHR/fetch, and persist the page to history.
    async fn render_one(
        browser: &Browser,
        scope: &ScopeGuard,
        ingest: &IngestHandle,
        session: SessionId,
        queued: QueuedUrl,
        cell: &ProgressCell,
    ) -> RenderOutcome {
        let url = queued.url.clone();

        // Scope gate — the browser's stand-in for the SendEngine egress check.
        // Out-of-scope URLs are dropped (never navigated), mirroring the HTTP
        // crawler where the egress gate drops them.
        if !url_in_scope(scope, &url) {
            tracing::debug!(url = %url, "browser crawler: out of scope, not navigated");
            return RenderOutcome {
                queued,
                rendered: None,
            };
        }

        cell.requests_sent.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();

        let rendered =
            match tokio::time::timeout(NAV_TIMEOUT, render_page(browser, url.as_str())).await {
                Ok(Ok((html, xhr))) => {
                    let parsed = parse_html(&url, &html);
                    // Browser-independent scrape of inline-script path literals.
                    let script_paths = super::extract_script_paths(&url, &html);
                    let exchange_id = ExchangeId::new();
                    record_rendered(
                        ingest,
                        exchange_id,
                        &url,
                        &html,
                        started.elapsed().as_millis() as u32,
                        session,
                    );
                    cell.pages_seen.fetch_add(1, Ordering::Relaxed);
                    Some(Rendered {
                        exchange_id: exchange_id.to_string(),
                        parsed,
                        xhr,
                        script_paths,
                    })
                }
                Ok(Err(e)) => {
                    tracing::debug!(url = %url, error = %e, "browser crawler: render failed");
                    None
                }
                Err(_) => {
                    tracing::debug!(url = %url, "browser crawler: navigation timed out");
                    None
                }
            };

        tokio::time::sleep(POLITENESS).await;
        RenderOutcome { queued, rendered }
    }

    /// Drive a single tab: open a blank page, subscribe to network events,
    /// navigate, wait for load, settle, snapshot the rendered DOM, and drain
    /// the buffered XHR/fetch requests.
    async fn render_page(
        browser: &Browser,
        url: &str,
    ) -> anyhow::Result<(String, Vec<(String, String)>)> {
        // Open blank first so Network is enabled (chromiumoxide enables it at
        // page init) and our listener is attached before navigation fires.
        let page = browser.new_page("about:blank").await?;
        let mut requests = page.event_listener::<EventRequestWillBeSent>().await?;

        page.goto(url).await?;
        page.wait_for_navigation().await?;
        tokio::time::sleep(NETWORK_SETTLE).await;

        let html = page.content().await?;

        // Drain whatever network events have buffered. These are already queued
        // in the listener channel, so a short per-item timeout cleanly ends the
        // drain once the buffer is empty.
        let mut xhr = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_millis(25), requests.next()).await {
                Ok(Some(ev)) => {
                    if matches!(
                        ev.r#type,
                        Some(ResourceType::Xhr) | Some(ResourceType::Fetch)
                    ) {
                        xhr.push((ev.request.method.clone(), ev.request.url.clone()));
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }

        let _ = page.close().await;
        Ok((html, xhr))
    }

    /// Fold a render outcome's rendered children into the frontier + node set.
    /// Mirrors [`http_engine::harvest`](crate::http_engine), plus XHR capture.
    fn harvest(
        outcome: RenderOutcome,
        frontier: &Arc<Mutex<Frontier>>,
        discovered: &Arc<Mutex<Vec<Discovered>>>,
        node_keys: &Arc<Mutex<HashSet<String>>>,
        scope: &ScopeGuard,
        cell: &Arc<ProgressCell>,
    ) {
        let Some(rendered) = outcome.rendered else {
            return;
        };
        let depth = outcome.queued.depth;
        let child_depth = depth + 1;

        tag_exchange(discovered, &outcome.queued.url, &rendered.exchange_id);

        for link in &rendered.parsed.links {
            frontier.lock().enqueue(link.clone(), child_depth);
            record_node(
                discovered,
                node_keys,
                Discovered {
                    url: link.to_string(),
                    method: "GET".into(),
                    via: DiscoverySource::Link,
                    params: query_params(link),
                    body_template: None,
                    depth: child_depth,
                    exchange_id: None,
                },
                cell,
            );
        }

        for asset in &rendered.parsed.assets {
            record_node(
                discovered,
                node_keys,
                Discovered {
                    url: asset.to_string(),
                    method: "GET".into(),
                    via: DiscoverySource::Asset,
                    params: query_params(asset),
                    body_template: None,
                    depth: child_depth,
                    exchange_id: None,
                },
                cell,
            );
        }

        for form in &rendered.parsed.forms {
            record_node(
                discovered,
                node_keys,
                Discovered {
                    url: form.action.to_string(),
                    method: form.method.clone(),
                    via: DiscoverySource::Form,
                    params: form.fields.clone(),
                    body_template: form.body_template(),
                    depth: child_depth,
                    exchange_id: None,
                },
                cell,
            );
        }

        // XHR/fetch endpoints: the whole reason for the browser crawler. They
        // are recorded as scanner seeds (via: Xhr), scope-gated, but never
        // navigated by the browser (they are API calls, not pages).
        for (method, raw_url) in &rendered.xhr {
            let Ok(url) = Url::parse(raw_url) else {
                continue;
            };
            if !url_in_scope(scope, &url) {
                continue;
            }
            record_node(
                discovered,
                node_keys,
                Discovered {
                    url: url.to_string(),
                    method: method.to_ascii_uppercase(),
                    via: DiscoverySource::Xhr,
                    params: query_params(&url),
                    body_template: None,
                    depth: child_depth,
                    exchange_id: None,
                },
                cell,
            );
        }

        // Script-referenced paths: same contract as XHR endpoints — recorded as
        // GET scanner seeds (via: Script), scope-gated so an out-of-scope path
        // is never emitted, but never navigated (they are candidate endpoints,
        // not necessarily pages). Deduping is handled by record_node.
        for url in &rendered.script_paths {
            if !url_in_scope(scope, url) {
                continue;
            }
            record_node(
                discovered,
                node_keys,
                Discovered {
                    url: url.to_string(),
                    method: "GET".into(),
                    via: DiscoverySource::Script,
                    params: query_params(url),
                    body_template: None,
                    depth: child_depth,
                    exchange_id: None,
                },
                cell,
            );
        }
    }

    /// Whether `url` is in scope. Delegates to the crate-level
    /// [`in_scope`](super::in_scope) so the gate matches what the
    /// browser-independent tests exercise.
    fn url_in_scope(scope: &ScopeGuard, url: &Url) -> bool {
        super::in_scope(scope, url)
    }

    /// Persist the navigated page to history as a synthetic exchange, so it
    /// shows up in the Site map like any HTTP-crawled page. The body is the
    /// *rendered* DOM wrapped in a minimal `200 OK` envelope (MVP limit).
    fn record_rendered(
        ingest: &IngestHandle,
        id: ExchangeId,
        url: &Url,
        html: &str,
        latency_ms: u32,
        session: SessionId,
    ) {
        let host = url.host_str().unwrap_or("").to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let scheme = url.scheme().to_string();
        let mut path = url.path().to_string();
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }
        if path.is_empty() {
            path.push('/');
        }

        let request_body = Bytes::from(format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: artemis-crawler-browser/0.1\r\n\
             Accept: text/html\r\nConnection: close\r\n\r\n"
        ));
        let response_body = Bytes::from(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\nX-Artemis-Rendered: chromium\r\n\r\n{html}",
            html.len()
        ));

        let _ = ingest.submit(IngestRecord {
            id,
            ts: time::OffsetDateTime::now_utc(),
            method: "GET".into(),
            scheme,
            host,
            port,
            path,
            request_body,
            status_code: Some(200),
            response_body,
            latency_ms: Some(latency_ms),
            tool_source: format!("crawler:{session}"),
            ..Default::default()
        });
    }

    /// Persist nodes + the terminal crawl state (mirrors the HTTP engine).
    fn persist(
        store: Option<&CrawlStore>,
        crawl_id: &str,
        discovered: &[Discovered],
        cell: &ProgressCell,
        final_state: CrawlState,
    ) {
        let Some(store) = store else { return };
        for d in discovered {
            if let Err(e) = store.insert_node(crawl_id, d) {
                tracing::warn!(error = %e, "browser crawler: insert_node failed");
            }
        }
        let p = cell.snapshot();
        let _ = store.update_progress(crawl_id, p.requests_sent, p.pages_seen);
        let _ = store.finish_crawl(crawl_id, final_state);
    }
}

/// Browser-independent tests for the extraction, scope-filter, dedup and
/// result-mapping logic. None of these launch Chromium, so they run in both the
/// default and `browser` builds (the functions under test are always compiled).
/// The one test that drives a real browser lives in `tests/http_crawl.rs` and
/// skips cleanly when no Chromium binary is available.
#[cfg(test)]
mod tests {
    use super::{extract_script_paths, in_scope};
    use crate::http_engine::query_params;
    use crate::{Discovered, DiscoverySource};
    use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
    use url::Url;

    /// An inline `<script>` that references several paths, mixed with strings
    /// that must NOT be mistaken for endpoints. The static HTML parser sees
    /// none of these — they exist only as JS string literals.
    const SPA_HTML: &str = r##"<!doctype html><html><head>
        <script src="/static/vendor.js"></script>
        </head><body><div id="app"></div>
        <script>
          const API = '/api/items';
          fetch("/api/v2/users?page=1");
          axios.get('/api/items');            // duplicate -> dedup
          var full = "http://127.0.0.1:9000/api/full";
          var ext  = "https://cdn.example.net/lib.js";  // cross-origin
          var proto = "//othercdn.example/x.js";         // protocol-relative
          var ctype = "application/json";                // not a path
          var tmpl  = `/api/user/${id}`;                 // template hole
          var frag  = "#section";                        // fragment only
          var rel   = "relative/thing";                  // not root-absolute
        </script></body></html>"##;

    fn base() -> Url {
        Url::parse("http://127.0.0.1:9000/app/index.html").unwrap()
    }

    /// Scope limited to 127.0.0.1 — the same shape the crawler enforces.
    fn loopback_scope() -> ScopeGuard {
        let cfg = ScopeConfig {
            rules: vec![ScopeRule {
                include: true,
                host_suffix: Some("127.0.0.1".into()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            }],
        };
        ScopeGuard::new(CompiledScope::compile(&cfg).unwrap())
    }

    #[test]
    fn extracts_root_absolute_and_absolute_url_paths() {
        let got: Vec<String> = extract_script_paths(&base(), SPA_HTML)
            .iter()
            .map(|u| u.to_string())
            .collect();

        // Root-absolute paths resolve against the origin, not the /app/ dir.
        assert!(got.contains(&"http://127.0.0.1:9000/api/items".to_string()));
        assert!(got.contains(&"http://127.0.0.1:9000/api/v2/users?page=1".to_string()));
        // An absolute same-origin URL is kept verbatim.
        assert!(got.contains(&"http://127.0.0.1:9000/api/full".to_string()));
        // A cross-origin absolute URL is still *extracted* (scope drops it later).
        assert!(got.contains(&"https://cdn.example.net/lib.js".to_string()));
    }

    #[test]
    fn rejects_non_endpoint_literals() {
        let got: Vec<String> = extract_script_paths(&base(), SPA_HTML)
            .iter()
            .map(|u| u.to_string())
            .collect();

        // Protocol-relative (another host, no scheme), a MIME type, a template
        // literal with a `${}` hole, a bare fragment, and a relative (non
        // root-absolute) reference are all excluded.
        assert!(
            got.iter().all(|u| !u.contains("othercdn")),
            "proto-relative leaked: {got:?}"
        );
        assert!(
            got.iter().all(|u| !u.contains("application/json")),
            "mime leaked: {got:?}"
        );
        assert!(
            got.iter().all(|u| !u.contains("${")),
            "template leaked: {got:?}"
        );
        assert!(
            got.iter().all(|u| !u.ends_with("#section")),
            "fragment leaked: {got:?}"
        );
        assert!(
            got.iter().all(|u| !u.contains("relative/thing")),
            "relative leaked: {got:?}"
        );
        // A `<script src>` body is empty here, so its src is NOT a script path
        // (it is captured separately as an Asset by the DOM parser).
        assert!(
            got.iter().all(|u| !u.contains("vendor.js")),
            "src leaked: {got:?}"
        );
    }

    #[test]
    fn duplicate_literals_are_deduped() {
        // '/api/items' appears twice in SPA_HTML (const + axios.get); it must
        // collapse to a single extracted URL.
        let count = extract_script_paths(&base(), SPA_HTML)
            .iter()
            .filter(|u| u.as_str() == "http://127.0.0.1:9000/api/items")
            .count();
        assert_eq!(count, 1, "duplicate script path not deduped");
    }

    #[test]
    fn empty_and_pathless_scripts_yield_nothing() {
        let html = r#"<html><body>
            <script></script>
            <script>var x = 1; doStuff("not-a-path"); log('ok');</script>
            </body></html>"#;
        assert!(extract_script_paths(&base(), html).is_empty());
    }

    #[test]
    fn scope_filter_drops_out_of_scope_paths() {
        let scope = loopback_scope();
        let extracted = extract_script_paths(&base(), SPA_HTML);

        // The cross-origin CDN URL is in the extracted set...
        assert!(extracted
            .iter()
            .any(|u| u.host_str() == Some("cdn.example.net")));
        // ...but the scope gate the harvest applies drops it, keeping only the
        // in-scope (127.0.0.1) paths.
        let kept: Vec<&Url> = extracted.iter().filter(|u| in_scope(&scope, u)).collect();
        assert!(!kept.is_empty());
        assert!(
            kept.iter().all(|u| u.host_str() == Some("127.0.0.1")),
            "an out-of-scope path survived the gate: {kept:?}"
        );
    }

    #[test]
    fn maps_extracted_path_into_a_script_seed() {
        // Mirror what harvest() builds from a scoped script path, and assert the
        // Discovered shape downstream (sitemap/scanner) consumes unchanged.
        let scope = loopback_scope();
        let url = extract_script_paths(&base(), SPA_HTML)
            .into_iter()
            .find(|u| u.path() == "/api/v2/users" && in_scope(&scope, u))
            .expect("the users endpoint should be extracted and in scope");

        let node = Discovered {
            url: url.to_string(),
            method: "GET".into(),
            via: DiscoverySource::Script,
            params: query_params(&url),
            body_template: None,
            depth: 1,
            exchange_id: None,
        };

        assert_eq!(node.via, DiscoverySource::Script);
        assert_eq!(node.via.as_str(), "script");
        assert_eq!(node.method, "GET");
        // Query param names become the scanner's candidate insertion points.
        assert_eq!(node.params, vec!["page"]);
        assert!(node.body_template.is_none());
    }
}
