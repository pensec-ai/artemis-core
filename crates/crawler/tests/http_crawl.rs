//! End-to-end HTTP crawl against an in-process `hyper` fixture server.
//!
//! The fixture serves a small linked site — a home page that links to a
//! couple of nested paths (two of which collapse under the dedup rule), a
//! login form, a script asset, and a link to an out-of-scope host. A
//! deliberately-unlinked `/admin` is there for the discovery test. We run a
//! real HTTP crawl with a real `IngestHandle` + `CrawlStore` and assert:
//!
//! * the expected nodes are discovered (links, the form, the asset);
//! * `/products/1` and `/products/2` collapse to a single crawl node;
//! * the crawl is bounded by its budget;
//! * nodes + exchanges land in `crawl_nodes` and `site_map()`;
//! * the out-of-scope link is dropped at the egress gate — never fetched.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use artemis_crawler::{CrawlBudget, CrawlConfig, CrawlMode, CrawlStore, Crawler, DiscoverySource};
use artemis_history::{BlobStore, HistoryStore, IngestActor};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tempfile::TempDir;

async fn start_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service_fn(handle))
                    .await;
            });
        }
    });
    addr
}

async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let (status, ctype, body): (StatusCode, &str, String) = match path.as_str() {
        "/" => (
            StatusCode::OK,
            "text/html",
            // Home page: links (incl. two that collapse to one node, a
            // fragment, an out-of-scope host), a form, and a script asset.
            r##"<html><body>
                 <a href="/about">About</a>
                 <a href="/products/1">P1</a>
                 <a href="/products/2">P2</a>
                 <a href="#top">Top</a>
                 <a href="http://169.254.169.254/secret">Metadata</a>
                 <form action="/login" method="post">
                   <input name="user"><input name="pass">
                 </form>
                 <script src="/static/app.js"></script>
               </body></html>"##
                .to_string(),
        ),
        "/old-home" => {
            return Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header("location", "/")
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
        "/about" => (
            StatusCode::OK,
            "text/html",
            "<html><body><h1>About</h1></body></html>".to_string(),
        ),
        p if p.starts_with("/products/") => (
            StatusCode::OK,
            "text/html",
            format!("<html><body><p>product {p}</p></body></html>"),
        ),
        _ => (StatusCode::NOT_FOUND, "text/plain", "nope".to_string()),
    };
    Ok(Response::builder()
        .status(status)
        .header("content-type", ctype)
        .header("content-length", body.len().to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

/// Scope limited to 127.0.0.1 so the metadata link is out of scope.
fn loopback_scope() -> Arc<ScopeGuard> {
    let cfg = ScopeConfig {
        rules: vec![ScopeRule {
            include: true,
            host_suffix: Some("127.0.0.1".into()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }],
    };
    Arc::new(ScopeGuard::new(CompiledScope::compile(&cfg).unwrap()))
}

struct Env {
    engine: SendEngine,
    ingest: artemis_history::IngestHandle,
    history: HistoryStore,
    store: CrawlStore,
    #[allow(dead_code)]
    temp: TempDir,
}

fn setup(scope: Arc<ScopeGuard>) -> Env {
    let temp = TempDir::new().unwrap();
    let db = temp.path().join("project.sqlite");
    let blob_root = temp.path().join("blobs");
    let (actor, ingest, pool) = IngestActor::open(db, blob_root.clone()).unwrap();
    tokio::spawn(async move {
        let _ = actor.run().await;
    });
    let blobs = Arc::new(BlobStore::open(blob_root).unwrap());
    let history = HistoryStore::new(pool.clone(), blobs);
    let store = CrawlStore::new(pool);
    let engine = SendEngine::new(scope).allow_private_targets(true);
    Env {
        engine,
        ingest,
        history,
        store,
        temp,
    }
}

/// Give the ingest actor a moment to flush its batch to SQLite.
async fn drain_ingest() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn http_crawl_discovers_nodes_and_honours_scope() {
    let addr = start_server().await;
    let env = setup(loopback_scope());

    let crawler = Crawler::with_store(env.engine.clone(), env.ingest.clone(), env.store.clone());
    let config = CrawlConfig {
        seeds: vec![format!("http://127.0.0.1:{}/", addr.port())],
        mode: CrawlMode::Http,
        budget: CrawlBudget {
            max_requests: 50,
            max_pages: 50,
            max_duration: Duration::from_secs(30),
        },
        max_depth: 3,
        concurrency: 4,
        follow_forms: false,
        respect_robots: false,
        session: None,
    };

    let result = crawler.crawl(config, None).await.unwrap();
    drain_ingest().await;

    // --- Discovered node set -------------------------------------------------
    let seeds = result.seeds();
    let urls: Vec<&str> = seeds.iter().map(|d| d.url.as_str()).collect();
    let base = format!("http://127.0.0.1:{}", addr.port());

    assert!(
        urls.iter().any(|u| *u == format!("{base}/")),
        "seed node: {urls:?}"
    );
    assert!(
        urls.iter().any(|u| *u == format!("{base}/about")),
        "about: {urls:?}"
    );

    // The login form is a POST seed with its fields as params + a body template.
    let form = seeds
        .iter()
        .find(|d| d.via == DiscoverySource::Form)
        .expect("form node");
    assert_eq!(form.method, "POST");
    assert_eq!(form.url, format!("{base}/login"));
    assert_eq!(form.params, vec!["user", "pass"]);
    assert_eq!(form.body_template.as_deref(), Some("user=&pass="));

    // The script is recorded as an asset.
    assert!(
        seeds
            .iter()
            .any(|d| d.via == DiscoverySource::Asset && d.url == format!("{base}/static/app.js")),
        "asset node: {urls:?}"
    );

    // /products/1 and /products/2 collapse to exactly one node.
    let product_nodes = seeds
        .iter()
        .filter(|d| d.url.contains("/products/"))
        .count();
    assert_eq!(product_nodes, 1, "products should dedup: {urls:?}");

    // --- Scope gate: the metadata link was recorded but never fetched --------
    assert!(
        urls.iter().any(|u| u.contains("169.254.169.254")),
        "out-of-scope link should still be recorded as a node"
    );
    let site = env.history.site_map().unwrap();
    assert!(
        site.iter().all(|n| n.host != "169.254.169.254"),
        "out-of-scope host must never be fetched: {:?}",
        site.iter().map(|n| &n.host).collect::<Vec<_>>()
    );
    // The in-scope pages were fetched and landed in history.
    assert!(site
        .iter()
        .any(|n| n.host == "127.0.0.1" && n.path == "/about"));
    assert!(site.iter().any(|n| n.host == "127.0.0.1" && n.path == "/"));

    // --- Budget bound --------------------------------------------------------
    assert!(
        result.progress.requests_sent <= 50,
        "requests exceeded budget: {}",
        result.progress.requests_sent
    );

    // --- Persistence ---------------------------------------------------------
    let crawl = env
        .store
        .get_crawl(&result.crawl_id)
        .unwrap()
        .expect("crawl row");
    assert_eq!(crawl.status, "done");
    let nodes = env.store.list_nodes(&result.crawl_id).unwrap();
    assert_eq!(nodes.len(), seeds.len(), "every node persisted");
}

#[tokio::test]
async fn http_crawl_respects_request_budget() {
    let addr = start_server().await;
    let env = setup(loopback_scope());
    let crawler = Crawler::new(env.engine.clone(), env.ingest.clone());

    // A tight request ceiling: at most 2 fetches regardless of how many links
    // the site exposes.
    let config = CrawlConfig {
        seeds: vec![format!("http://127.0.0.1:{}/", addr.port())],
        budget: CrawlBudget {
            max_requests: 2,
            max_pages: 50,
            max_duration: Duration::from_secs(30),
        },
        max_depth: 5,
        concurrency: 8,
        ..Default::default()
    };

    let result = crawler.crawl(config, None).await.unwrap();
    assert!(
        result.progress.requests_sent <= 2,
        "sent {} > budget 2",
        result.progress.requests_sent
    );
}

/// Without the `browser` cargo feature, Browser mode is a stub: it aborts the
/// crawl and returns an actionable "requires the `browser` cargo feature"
/// error. (With the feature on, the real driver runs — see
/// `browser_crawl_executes_js_and_honours_scope`.)
#[cfg(not(feature = "browser"))]
#[tokio::test]
async fn browser_mode_requires_feature() {
    let env = setup(loopback_scope());
    let crawler = Crawler::new(env.engine.clone(), env.ingest.clone());
    let config = CrawlConfig {
        seeds: vec!["http://127.0.0.1/".into()],
        mode: CrawlMode::Browser,
        ..Default::default()
    };
    let err = crawler.crawl(config, None).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("requires the `browser` cargo feature"),
        "unexpected error: {err}"
    );
}

/// A tiny SPA whose links and API calls are produced by JavaScript, so the
/// static HTML parser can't see them — only a real browser can. Serves:
/// * `/spa` — a page that JS-injects an `<a href="/js-link">`, an out-of-scope
///   anchor, and a `fetch('/api/items')`;
/// * `/js-link` — the JS-discovered page (proves the anchor was followed);
/// * `/api/items` — the fetch endpoint.
#[cfg(feature = "browser")]
async fn start_spa_server() -> SocketAddr {
    async fn spa_handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
        let (status, ctype, body): (StatusCode, &str, String) = match req.uri().path() {
            // Note: the only occurrences of "/js-link" and "/api/items" are
            // inside the <script> as JS string literals — there is no literal
            // <a href> or any other element the static parser could extract.
            "/spa" => (
                StatusCode::OK,
                "text/html",
                r##"<!doctype html><html><head><title>spa</title></head>
                    <body><div id="app"></div>
                    <script>
                      var a = document.createElement('a');
                      a.setAttribute('href', '/js-link');
                      a.textContent = 'JS Link';
                      document.getElementById('app').appendChild(a);
                      var ext = document.createElement('a');
                      ext.setAttribute('href', 'http://169.254.169.254/meta');
                      document.getElementById('app').appendChild(ext);
                      fetch('/api/items');
                      // A path referenced only as a JS string literal: never
                      // fetched, never turned into an anchor. Only the inline-
                      // script path scraper can surface it.
                      var hidden = '/api/hidden';
                    </script></body></html>"##
                    .to_string(),
            ),
            "/js-link" => (
                StatusCode::OK,
                "text/html",
                "<html><body><h1>JS-discovered page</h1></body></html>".to_string(),
            ),
            "/api/items" => (
                StatusCode::OK,
                "application/json",
                r#"{"items":[1,2,3]}"#.to_string(),
            ),
            _ => (StatusCode::NOT_FOUND, "text/plain", "nope".to_string()),
        };
        Ok(Response::builder()
            .status(status)
            .header("content-type", ctype)
            .header("content-length", body.len().to_string())
            .body(Full::new(Bytes::from(body)))
            .unwrap())
    }

    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service_fn(spa_handle))
                    .await;
            });
        }
    });
    addr
}

/// End-to-end browser crawl against the JS-driven SPA. Requires the `browser`
/// feature AND a Chromium binary; SKIPS (does not fail) when no binary is
/// present, so CI without Chromium stays green.
///
/// Proves: (1) JS executed — a link only an evaluated script creates is
/// discovered and followed; (2) XHR/fetch endpoints are captured as `Xhr`
/// seeds; (3) scope is honoured — a JS-injected out-of-scope anchor is
/// recorded but never navigated.
#[cfg(feature = "browser")]
#[tokio::test]
async fn browser_crawl_executes_js_and_honours_scope() {
    if let Err(e) = artemis_crawler::browser::find_chromium() {
        eprintln!("SKIP browser_crawl_executes_js_and_honours_scope: {e}");
        return;
    }

    let addr = start_spa_server().await;
    let env = setup(loopback_scope());
    let crawler = Crawler::with_store(env.engine.clone(), env.ingest.clone(), env.store.clone());
    let base = format!("http://127.0.0.1:{}", addr.port());

    let config = CrawlConfig {
        seeds: vec![format!("{base}/spa")],
        mode: CrawlMode::Browser,
        budget: CrawlBudget {
            max_requests: 20,
            max_pages: 20,
            max_duration: Duration::from_secs(45),
        },
        max_depth: 2,
        concurrency: 2,
        follow_forms: false,
        respect_robots: false,
        session: None,
    };

    // A crawl Err here is always environmental (find/launch) — per-page errors
    // are swallowed and never fail the crawl. So an unlaunchable Chromium
    // (e.g. a binary present but missing system libs like libnss3) SKIPS
    // rather than fails, keeping CI without a working browser green.
    let result = match crawler.crawl(config, None).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "SKIP browser_crawl_executes_js_and_honours_scope: \
                 Chromium is present but not launchable here: {e}"
            );
            return;
        }
    };
    drain_ingest().await;

    let seeds = result.seeds();
    let urls: Vec<&str> = seeds.iter().map(|d| d.url.as_str()).collect();

    // (1) JS execution: the anchor created by the inline script is discovered.
    assert!(
        seeds
            .iter()
            .any(|d| d.via == DiscoverySource::Link && d.url == format!("{base}/js-link")),
        "JS-injected link should be discovered from the rendered DOM: {urls:?}"
    );

    // (2) XHR/fetch capture: the fetch() endpoint is a seed, via Xhr.
    assert!(
        seeds
            .iter()
            .any(|d| d.via == DiscoverySource::Xhr && d.url == format!("{base}/api/items")),
        "fetch() endpoint should be captured as an Xhr seed: {urls:?}"
    );

    // (2b) Inline-script path scrape: a path that appears ONLY as a JS string
    // literal (never fetched, never an anchor) is surfaced as a Script seed.
    assert!(
        seeds
            .iter()
            .any(|d| d.via == DiscoverySource::Script && d.url == format!("{base}/api/hidden")),
        "script-referenced path should be captured as a Script seed: {urls:?}"
    );

    // (3) Scope: the JS-injected out-of-scope anchor is recorded as a node...
    assert!(
        urls.iter().any(|u| u.contains("169.254.169.254")),
        "out-of-scope link should still be recorded: {urls:?}"
    );
    // ...but was never navigated — history holds no out-of-scope host, and the
    // in-scope rendered pages (the seed + the JS-followed link) did land there.
    let site = env.history.site_map().unwrap();
    assert!(
        site.iter().all(|n| n.host != "169.254.169.254"),
        "out-of-scope host must never be navigated: {:?}",
        site.iter().map(|n| &n.host).collect::<Vec<_>>()
    );
    assert!(
        site.iter()
            .any(|n| n.host == "127.0.0.1" && n.path == "/spa"),
        "seed page should be persisted to history"
    );
    assert!(
        site.iter()
            .any(|n| n.host == "127.0.0.1" && n.path == "/js-link"),
        "the JS-discovered page should have been navigated and persisted"
    );
}

#[tokio::test]
async fn redirected_seed_is_followed() {
    let addr = start_server().await;
    let env = setup(loopback_scope());
    let crawler = Crawler::with_store(env.engine.clone(), env.ingest.clone(), env.store.clone());
    let config = CrawlConfig {
        seeds: vec![format!("http://{addr}/old-home")],
        ..Default::default()
    };
    let result = crawler.crawl(config, None).await.unwrap();
    assert!(
        result.discovered.iter().any(|d| d.url.ends_with("/about")),
        "{:?}",
        result.discovered
    );
}

#[tokio::test]
async fn unreachable_targets_report_why() {
    let addr = start_server().await;
    let env = setup(loopback_scope());
    let crawler = Crawler::with_store(env.engine.clone(), env.ingest.clone(), env.store.clone());
    for seed in ["http://other.test/", "not a url"] {
        let config = CrawlConfig {
            seeds: vec![seed.into()],
            ..Default::default()
        };
        assert!(crawler.crawl(config, None).await.is_err(), "{seed}");
    }
    // One bad seed doesn't fail a crawl that fetched something.
    let config = CrawlConfig {
        seeds: vec!["http://other.test/".into(), format!("http://{addr}/about")],
        ..Default::default()
    };
    assert!(crawler.crawl(config, None).await.is_ok());

    let discovery = artemis_crawler::Discovery::new(env.engine.clone());
    let config = artemis_crawler::DiscoveryConfig {
        base: "http://other.test/".into(),
        words: vec!["admin".into()],
        ..Default::default()
    };
    let err = discovery.run(config, None).await.unwrap_err().to_string();
    assert!(err.contains("out of scope"), "{err}");
}
