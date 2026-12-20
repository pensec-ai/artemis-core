//! End-to-end smoke test for the Streamable HTTP MCP gateway inside the
//! desktop app process.
//!
//! Spins up a full `AppDeps` + registry + audit writer + the HTTP
//! gateway on a loopback port, then connects an rmcp HTTP client (same
//! transport Claude Desktop / Cursor / Claude Code use) and round-trips
//! `tools/list` + a Low-tier `decoder.transform` call. Proves the chain
//! works end-to-end without a real Tauri runtime.
//!
//! Note: the GUI approval gateway needs a `tauri::AppHandle` to emit
//! events, so we don't exercise the High-tier modal path here (covered
//! by the Phase-1 walkthrough + the Checkpoint-4 unit tests). The
//! smoke test uses `AutoAllowGateway` to let Low/Medium tools through.

use std::sync::Arc;
use std::time::Duration;

use artemis_audit::AuditWriter;
use artemis_capability_bus::{ArcGateway, AutoAllowGateway, ToolRegistry};
use artemis_history::{BlobStore, HistoryStore, IngestActor, WsFrameStore};
use artemis_intruder::IntruderStore;
use artemis_mcp_server::BusAdapter;
use artemis_proxy::Interceptor;
use artemis_repeater::Repeater;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use artemis_tls_ca::{LeafMinter, RootCa};
use artemis_tools::{register_all, AppDeps};
use axum::Router;
use parking_lot::Mutex;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::{ClientHandler, ServiceExt};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Default)]
struct NullClient;
impl ClientHandler for NullClient {}

/// Set everything up and bind the server on `127.0.0.1:0`; return the
/// bound port and a cancellation token that stops the server.
async fn bind_server() -> (u16, CancellationToken, tempfile::TempDir) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempdir().unwrap();
    let data_dir = dir.path().to_path_buf();

    let root_ca = Arc::new(RootCa::load_or_create(&data_dir).unwrap());
    let minter = Arc::new(LeafMinter::new(root_ca.clone()));

    let db_path = data_dir.join("project.sqlite");
    let blob_root = data_dir.join("blobs");
    let (actor, ingest, pool) = IngestActor::open(db_path, blob_root.clone()).unwrap();
    let blobs = Arc::new(BlobStore::open(blob_root).unwrap());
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
    let scheduler = std::sync::Arc::new(artemis_scheduler::Scheduler::new(pool.clone()));

    tokio::spawn(async move {
        let _ = actor.run().await;
    });

    let rules = vec![ScopeRule {
        include: true,
        host_suffix: Some(String::new()),
        host_regex: None,
        path_prefix: None,
        https_only: false,
    }];
    let compiled = CompiledScope::compile(&ScopeConfig {
        rules: rules.clone(),
    })
    .unwrap();
    let scope = Arc::new(ScopeGuard::new(compiled));
    let send_engine = SendEngine::new(scope.clone()).allow_private_targets(true);
    let repeater = Arc::new(Repeater::new(send_engine.clone(), ingest.clone()));
    let intruder = Arc::new(IntruderStore::new());
    let (event_tx, _) = broadcast::channel(1024);
    let interceptor = Arc::new(Interceptor::new(event_tx.clone()));

    let scanner = Arc::new(artemis_scanner::Scanner::new(
        history.clone(),
        findings.clone(),
        send_engine.clone(),
        artemis_scanner::PassiveRegistry::new(),
        artemis_scanner::ActiveRegistry::new(),
    ));
    let crawler = Arc::new(artemis_crawler::Crawler::with_store(
        send_engine.clone(),
        ingest.clone(),
        crawl_store.clone(),
    ));
    let collaborator = Arc::new(Mutex::new(
        artemis_collaborator::client_for(artemis_collaborator::CollabMode::LocalOnly)
            .await
            .expect("local collab"),
    ));

    let deps = Arc::new(AppDeps {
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
        data_dir: data_dir.clone(),
    });
    let registry: Arc<ToolRegistry<AppDeps>> = Arc::new(ToolRegistry::new());
    register_all(&registry);

    let audit = AuditWriter::open(data_dir.join("audit.jsonl"))
        .await
        .unwrap();
    let gateway: ArcGateway = Arc::new(AutoAllowGateway);
    let cancel = CancellationToken::new();

    let reg_f = registry.clone();
    let deps_f = deps.clone();
    let gw_f = gateway.clone();
    let audit_f = audit.clone();

    let service = StreamableHttpService::new(
        move || {
            Ok(BusAdapter::new(
                reg_f.clone(),
                deps_f.clone(),
                gw_f.clone(),
                audit_f.clone(),
            ))
        },
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_json_response(true)
            .with_cancellation_token(cancel.child_token()),
    );
    let router = Router::new().nest_service("/mcp", service);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown = cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move { shutdown.cancelled_owned().await })
            .await;
    });

    (port, cancel, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_round_trips_tools_list_and_decoder_transform() {
    let (port, cancel, _dir) = bind_server().await;
    // Tiny grace period so the axum serve loop is accepting.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let url = format!("http://127.0.0.1:{port}/mcp");
    let transport = StreamableHttpClientTransport::from_uri(url);
    let client = NullClient.serve(transport).await.expect("connect");

    let tools = client.list_all_tools().await.expect("list_all_tools");
    let names: Vec<_> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        names.len(),
        artemis_tools::TOOL_COUNT,
        "full catalogue ({} tools); got {names:?}",
        artemis_tools::TOOL_COUNT
    );
    assert!(names.contains(&"decoder.transform"));
    assert!(names.contains(&"intruder.launch"));
    assert!(names.contains(&"findings.list"));
    assert!(names.contains(&"scanner.active_scan"));
    assert!(names.contains(&"crawler.start"));
    assert!(names.contains(&"collaborator.generate_payload"));

    let call = client
        .call_tool(
            CallToolRequestParams::new("decoder.transform").with_arguments(
                serde_json::json!({
                    "input_b64": "YXJ0ZW1pcw==",
                    "op": "base64",
                    "direction": "encode",
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .expect("decoder.transform");
    assert_eq!(call.is_error, Some(false));
    let structured = call.structured_content.as_ref().expect("structured");
    assert_eq!(structured["output_text"], "YXJ0ZW1pcw==");

    client.cancel().await.ok();
    cancel.cancel();
}
