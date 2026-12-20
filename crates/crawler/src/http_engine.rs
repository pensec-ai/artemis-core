//! The tier-1 static fetch loop over [`SendEngine`]: a bounded worker pool
//! (a [`JoinSet`] capped at `concurrency`) drains the shared [`Frontier`],
//! fetches each URL, records the exchange into history, parses the HTML, and
//! pushes newly-seen in-scope URLs back at `depth + 1`. Scope is enforced at
//! egress inside the engine, so an out-of-scope URL just returns `Err` and is
//! dropped. Discovered forms are recorded as seeds but never auto-fired.

use crate::frontier::{Frontier, QueuedUrl};
use crate::parse::{parse_html, ParsedPage};
use crate::{
    CrawlConfig, CrawlResult, CrawlState, Crawler, Discovered, DiscoverySource, ProgressCell,
    SessionRef,
};
use artemis_core::{ExchangeId, SessionId, ToolSource};
use artemis_history::IngestRecord;
use artemis_sendengine::{SendEngine, SendRequest, SendResponse};
use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use url::Url;

/// Per-request timeout for crawl fetches.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// The outcome of fetching one URL, handed back to the driver for enqueueing.
struct FetchOutcome {
    queued: QueuedUrl,
    exchange_id: String,
    /// `Some` only when the response was HTML that parsed into children.
    parsed: Option<ParsedPage>,
    /// Why the fetch failed, if it did.
    error: Option<String>,
}

/// Run an HTTP crawl to completion.
pub(crate) async fn run_http_crawl(
    crawler: &Crawler,
    config: CrawlConfig,
    session: SessionId,
    cell: Arc<ProgressCell>,
) -> anyhow::Result<CrawlResult> {
    let crawl_id = cell.crawl_id.clone();
    let engine = crawler.engine().clone();
    let ingest = crawler.ingest().clone();
    let store = crawler.store().cloned();

    // Persist the crawl row up front (if a store is attached).
    if let Some(store) = &store {
        let budget_json = serde_json::to_string(&config.budget).unwrap_or_default();
        if let Err(e) = store.create_crawl(&crawl_id, config.mode, &config.seeds, &budget_json) {
            tracing::warn!(error = %e, "crawler: create_crawl failed");
        }
    }

    let frontier = Arc::new(Mutex::new(Frontier::new(&config.budget, config.max_depth)));
    let discovered: Arc<Mutex<Vec<Discovered>>> = Arc::new(Mutex::new(Vec::new()));
    // Dedup discovered nodes so repeated links/assets don't pile up as seeds.
    let node_keys: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

    // The first reason a URL could not be fetched, reported if nothing was.
    let mut failure: Option<String> = None;

    // Seed the frontier and record each seed as a depth-0 Link node.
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
                Err(e) => failure = failure.or(Some(format!("{raw}: {e}"))),
            }
        }
    }

    let session_ref = config.session.clone().unwrap_or_default();
    let concurrency = config.concurrency.max(1) as usize;
    let deadline = Instant::now() + config.budget.max_duration;
    let mut aborted = false;

    let mut join: JoinSet<FetchOutcome> = JoinSet::new();

    loop {
        // Deadline hit: stop launching and drain what's in flight.
        if Instant::now() >= deadline {
            frontier.lock().clear();
            aborted = true;
        }

        // Fill the worker pool up to `concurrency`, as long as the frontier
        // has work and the request budget allows it.
        while join.len() < concurrency {
            let next = {
                let mut f = frontier.lock();
                if !f.can_request() {
                    f.clear();
                    None
                } else {
                    match f.pop() {
                        Some(q) => {
                            // Reserve the slot before sending.
                            let _ = f.take_request();
                            Some(q)
                        }
                        None => None,
                    }
                }
            };
            let Some(queued) = next else { break };

            let engine = engine.clone();
            let ingest_cl = ingest.clone();
            let session_ref = session_ref.clone();
            let cell = cell.clone();
            join.spawn(async move {
                fetch_one(&engine, &ingest_cl, session, &session_ref, queued, &cell).await
            });
        }

        // Nothing running and nothing left to launch: done.
        if join.is_empty() {
            break;
        }

        // Harvest one finished fetch and enqueue its children.
        if let Some(res) = join.join_next().await {
            match res {
                Ok(mut outcome) => {
                    failure = failure.or(outcome.error.take());
                    harvest(outcome, &frontier, &discovered, &node_keys, &config, &cell);
                    if let Some(store) = &store {
                        let p = cell.snapshot();
                        let _ = store.update_progress(&crawl_id, p.requests_sent, p.pages_seen);
                    }
                }
                Err(e) => tracing::warn!(error = %e, "crawler: worker panicked/cancelled"),
            }
        }
    }

    let failure = failure.filter(|_| cell.snapshot().pages_seen == 0);
    let final_state = if aborted || failure.is_some() {
        CrawlState::Aborted
    } else {
        CrawlState::Done
    };
    *cell.state.lock() = final_state;

    let discovered = Arc::try_unwrap(discovered)
        .map(Mutex::into_inner)
        .unwrap_or_else(|arc| arc.lock().clone());

    // Persist nodes + the terminal crawl state.
    if let Some(store) = &store {
        for d in &discovered {
            if let Err(e) = store.insert_node(&crawl_id, d) {
                tracing::warn!(error = %e, "crawler: insert_node failed");
            }
        }
        let p = cell.snapshot();
        let _ = store.update_progress(&crawl_id, p.requests_sent, p.pages_seen);
        let _ = store.finish_crawl(&crawl_id, final_state);
    }

    if let Some(reason) = failure {
        anyhow::bail!("nothing could be fetched: {reason}");
    }

    Ok(CrawlResult {
        crawl_id,
        discovered,
        progress: cell.snapshot(),
    })
}

/// Fetch one URL, record it to history, and parse any HTML response.
async fn fetch_one(
    engine: &SendEngine,
    ingest: &artemis_history::IngestHandle,
    session: SessionId,
    session_ref: &SessionRef,
    queued: QueuedUrl,
    cell: &ProgressCell,
) -> FetchOutcome {
    let url = &queued.url;
    let host = url.host_str().unwrap_or("").to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let scheme = url.scheme().to_string();
    let raw_req = build_get_request(url, &host, port, session_ref);

    cell.requests_sent.fetch_add(1, Ordering::Relaxed);

    let req = SendRequest {
        scheme: scheme.clone(),
        host: host.clone(),
        port,
        raw: raw_req.clone(),
        timeout: REQUEST_TIMEOUT,
        source: ToolSource::Crawler { session },
        session_rule: None,
    };

    let exchange_id = ExchangeId::new();
    let mut error = None;
    let parsed = match engine.send(req).await {
        Ok(resp) => {
            record_exchange(
                ingest,
                exchange_id,
                url,
                &host,
                port,
                &scheme,
                &raw_req,
                &resp,
                session,
            );
            cell.pages_seen.fetch_add(1, Ordering::Relaxed);
            parse_response(url, &resp)
        }
        Err(e) => {
            // Out-of-scope rejection or a transport error: drop this URL.
            tracing::debug!(url = %url, error = %e, "crawler: fetch dropped");
            error = Some(e.to_string());
            None
        }
    };

    FetchOutcome {
        queued,
        exchange_id: exchange_id.to_string(),
        parsed,
        error,
    }
}

/// Fold a fetch outcome's parsed children into the frontier and node set.
fn harvest(
    outcome: FetchOutcome,
    frontier: &Arc<Mutex<Frontier>>,
    discovered: &Arc<Mutex<Vec<Discovered>>>,
    node_keys: &Arc<Mutex<HashSet<String>>>,
    config: &CrawlConfig,
    cell: &Arc<ProgressCell>,
) {
    let Some(page) = outcome.parsed else { return };
    let depth = outcome.queued.depth;
    let child_depth = depth + 1;
    let exchange_id = outcome.exchange_id;

    // Stamp the page's own node (the seed/link we just fetched) with its
    // exchange id, so the scanner can link back to history.
    tag_exchange(discovered, &outcome.queued.url, &exchange_id);

    // Links: enqueue for crawling + record as Link nodes.
    for link in &page.links {
        let newly = frontier.lock().enqueue(link.clone(), child_depth);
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
        let _ = newly; // enqueue result is advisory; the node is recorded either way
    }

    // Assets: recorded as nodes, not crawled for further links.
    for asset in &page.assets {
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

    // Forms: always recorded as seeds. Only safe GET forms are enqueued for
    // auto-submit when `follow_forms` is set; POST/other forms are never
    // auto-fired by the crawler.
    for form in &page.forms {
        let body_template = form.body_template();
        record_node(
            discovered,
            node_keys,
            Discovered {
                url: form.action.to_string(),
                method: form.method.clone(),
                via: DiscoverySource::Form,
                params: form.fields.clone(),
                body_template,
                depth: child_depth,
                exchange_id: None,
            },
            cell,
        );
        if config.follow_forms && form.method == "GET" {
            // Build a GET URL carrying the form's empty fields as query params.
            let mut action = form.action.clone();
            {
                let mut qp = action.query_pairs_mut();
                for f in &form.fields {
                    qp.append_pair(f, "");
                }
            }
            frontier.lock().enqueue(action, child_depth);
        }
    }
}

/// Record a discovered node, deduped on its `(method, normalized-url, via)`
/// key. Bumps the `nodes_found` counter on a genuinely new node.
pub(crate) fn record_node(
    discovered: &Arc<Mutex<Vec<Discovered>>>,
    node_keys: &Arc<Mutex<HashSet<String>>>,
    node: Discovered,
    cell: &ProgressCell,
) {
    let key = format!(
        "{}|{}|{}",
        node.method,
        crate::frontier::normalize_url_key(&Url::parse(&node.url).unwrap_or_else(|_| {
            // Fall back to a dummy base so a malformed URL still produces a key.
            Url::parse("http://invalid.local/").unwrap()
        })),
        node.via.as_str()
    );
    let mut keys = node_keys.lock();
    if keys.insert(key) {
        drop(keys);
        discovered.lock().push(node);
        cell.nodes_found.fetch_add(1, Ordering::Relaxed);
    }
}

/// Stamp the already-recorded node for `url` with its history `exchange_id`.
pub(crate) fn tag_exchange(discovered: &Arc<Mutex<Vec<Discovered>>>, url: &Url, exchange_id: &str) {
    let target = url.to_string();
    let mut nodes = discovered.lock();
    for n in nodes.iter_mut() {
        if n.url == target && n.exchange_id.is_none() && n.method == "GET" {
            n.exchange_id = Some(exchange_id.to_string());
            break;
        }
    }
}

/// Build a byte-exact `GET` request for `url`.
fn build_get_request(url: &Url, host: &str, port: u16, session: &SessionRef) -> Bytes {
    let mut path = url.path().to_string();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    if path.is_empty() {
        path.push('/');
    }
    // Only add the port to the Host header when it isn't the scheme default,
    // matching what a browser sends.
    let default_port = if url.scheme() == "https" { 443 } else { 80 };
    let host_header = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: artemis-crawler/0.1\r\nAccept: */*\r\n"
    );
    for (name, value) in &session.headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    Bytes::from(req.into_bytes())
}

/// Submit a fetched exchange into history, mirroring the Repeater's path.
#[allow(clippy::too_many_arguments)]
fn record_exchange(
    ingest: &artemis_history::IngestHandle,
    id: ExchangeId,
    url: &Url,
    host: &str,
    port: u16,
    scheme: &str,
    raw_req: &Bytes,
    resp: &SendResponse,
    session: SessionId,
) {
    let mut path = url.path().to_string();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    if path.is_empty() {
        path.push('/');
    }
    let _ = ingest.submit(IngestRecord {
        id,
        ts: time::OffsetDateTime::now_utc(),
        method: "GET".into(),
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
        path,
        request_body: raw_req.clone(),
        status_code: Some(resp.status),
        response_body: resp.raw.clone(),
        latency_ms: Some(resp.latency_ms),
        tool_source: format!("crawler:{session}"),
        ..Default::default()
    });
}

/// The target of a redirect response, resolved against `url`.
fn redirect_target(url: &Url, resp: &SendResponse) -> Option<Url> {
    if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let mut headers = [httparse::EMPTY_HEADER; 256];
    let mut head = httparse::Response::new(&mut headers);
    head.parse(&resp.raw).ok()?;
    let location = head
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("location"))?;
    let target = url
        .join(std::str::from_utf8(location.value).ok()?.trim())
        .ok()?;
    matches!(target.scheme(), "http" | "https").then_some(target)
}

/// Parse a response into child links/assets/forms. A redirect is a page with
/// one link. Returns `None` for other non-HTML responses.
fn parse_response(url: &Url, resp: &SendResponse) -> Option<ParsedPage> {
    if let Some(target) = redirect_target(url, resp) {
        return Some(ParsedPage {
            links: vec![target],
            ..Default::default()
        });
    }
    // Peel Content-Encoding, then split head from body.
    let (decoded, _) = artemis_history::decode_http_blob(&resp.raw);
    let head_end = decoded.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = &decoded[..head_end];
    if !looks_like_html(head) {
        return None;
    }
    let body = &decoded[head_end..];
    let html = String::from_utf8_lossy(body);
    Some(parse_html(url, &html))
}

/// Whether the response head declares an HTML content type (or declares none,
/// in which case we optimistically try to parse).
fn looks_like_html(head: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    if resp.parse(head).is_err() {
        return false;
    }
    let ctype = resp
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(|s| s.to_ascii_lowercase());
    match ctype {
        Some(c) => c.contains("text/html") || c.contains("application/xhtml"),
        // No content-type header: give the parser a chance (static servers).
        None => true,
    }
}

/// The query parameter names of a URL, in order.
pub(crate) fn query_params(url: &Url) -> Vec<String> {
    url.query_pairs().map(|(k, _)| k.into_owned()).collect()
}
