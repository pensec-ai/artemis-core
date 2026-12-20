//! Content-discovery integration: soft-404 calibration.
//!
//! The fixture server answers `200 OK` with a *fixed generic body* for every
//! unknown path (a classic soft-404), and a distinct, larger body for the
//! genuinely-present `/admin`. A correct discovery pass must calibrate against
//! the generic baseline, suppress the soft-404 noise, and surface only
//! `/admin`.

use std::net::SocketAddr;
use std::sync::Arc;

use artemis_crawler::{Discovery, DiscoveryConfig, DiscoveryMode, DiscoverySource};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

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
    // /admin is a real, distinct page. Everything else is a soft-404: 200 with
    // a fixed generic body, no matter the path.
    let body = if path == "/admin" {
        // A clearly-distinct, substantially larger page than the soft-404.
        format!(
            "<html><body><h1>Admin panel</h1><p>{}</p></body></html>",
            "Restricted administrative area. ".repeat(20)
        )
    } else {
        "<html><body>Not found, but have a 200 anyway.</body></html>".to_string()
    };
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html")
        .header("content-length", body.len().to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

fn allow_all() -> Arc<ScopeGuard> {
    let cfg = ScopeConfig {
        rules: vec![ScopeRule {
            include: true,
            host_suffix: Some(String::new()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }],
    };
    Arc::new(ScopeGuard::new(CompiledScope::compile(&cfg).unwrap()))
}

#[tokio::test]
async fn soft_404_calibration_surfaces_only_the_real_hit() {
    let addr = start_server().await;
    let engine = SendEngine::new(allow_all()).allow_private_targets(true);
    let discovery = Discovery::new(engine);

    let config = DiscoveryConfig {
        base: format!("http://127.0.0.1:{}/", addr.port()),
        // A mix of words that all soft-404, plus the real one.
        words: vec![
            "login".into(),
            "config".into(),
            "backup".into(),
            "admin".into(),
            "dashboard".into(),
        ],
        extensions: vec![],
        concurrency: 1,
        mode: DiscoveryMode::Path,
    };

    let hits = discovery.run(config, None).await.unwrap();

    // Exactly one hit: /admin. The soft-404s are suppressed by the baseline.
    assert_eq!(hits.len(), 1, "hits: {hits:?}");
    let hit = &hits[0];
    assert_eq!(hit.via, DiscoverySource::Wordlist);
    assert!(
        hit.url.ends_with("/admin"),
        "unexpected hit url: {}",
        hit.url
    );
}
