//! Shared harness: a real `AppDeps` + registry for the loop tests.

#![allow(dead_code)]

use std::sync::Arc;

use artemis_capability_bus::ToolRegistry;
use artemis_history::{BlobStore, HistoryStore, IngestActor, WsFrameStore};
use artemis_intruder::IntruderStore;
use artemis_proxy::Interceptor;
use artemis_repeater::Repeater;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use artemis_tls_ca::{LeafMinter, RootCa};
use artemis_tools::{register_all, AppDeps};
use parking_lot::Mutex;
use tempfile::TempDir;
use tokio::sync::broadcast;

pub struct Harness {
    pub deps: Arc<AppDeps>,
    pub registry: Arc<ToolRegistry<AppDeps>>,
    pub _temp: TempDir,
}

pub async fn harness() -> Harness {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();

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
    let scope = Arc::new(ScopeGuard::new(
        CompiledScope::compile(&ScopeConfig {
            rules: rules.clone(),
        })
        .unwrap(),
    ));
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

    Harness {
        deps,
        registry,
        _temp: temp,
    }
}
