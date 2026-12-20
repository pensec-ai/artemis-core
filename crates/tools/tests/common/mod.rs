//! Shared fixtures for the tool integration tests.
//!
//! Spins up a full `AppDeps` against a temp project directory. Keeps the
//! `IngestActor` running on the current tokio runtime so tool handlers that
//! query the proxy history see the records they expect.

// Rust compiles this module separately into every integration-test binary;
// not every file uses every helper, so dead-code on a single-file basis is
// expected here.
#![allow(dead_code, unused_imports)]

use std::sync::Arc;

use artemis_history::{BlobStore, HistoryStore, IngestActor, IngestHandle, WsFrameStore};
use artemis_intruder::IntruderStore;
use artemis_proxy::Interceptor;
use artemis_repeater::Repeater;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use artemis_tls_ca::{LeafMinter, RootCa};
use artemis_tools::AppDeps;
use parking_lot::Mutex;
use tempfile::TempDir;
use tokio::sync::broadcast;

pub struct Harness {
    pub deps: Arc<AppDeps>,
    #[allow(dead_code)]
    pub temp: TempDir, // kept alive to keep the data dir
}

/// Scope rule that matches every host; used by default so repeater/intruder
/// tests can egress freely during testing.
pub fn allow_all() -> Vec<ScopeRule> {
    vec![ScopeRule {
        include: true,
        host_suffix: Some(String::new()),
        host_regex: None,
        path_prefix: None,
        https_only: false,
    }]
}

/// Scope rule set with just the given include host suffix — nothing else is
/// in scope.
pub fn only_host(suffix: &str) -> Vec<ScopeRule> {
    vec![ScopeRule {
        include: true,
        host_suffix: Some(suffix.into()),
        host_regex: None,
        path_prefix: None,
        https_only: false,
    }]
}

pub async fn harness(rules: Vec<ScopeRule>) -> Harness {
    // rustls has process-wide crypto install; be tolerant of a prior test
    // having set it already.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let temp = TempDir::new().expect("tempdir");
    let data_dir = temp.path().to_path_buf();

    let root_ca = Arc::new(RootCa::load_or_create(&data_dir).expect("ca"));
    let minter = Arc::new(LeafMinter::new(root_ca.clone()));

    let db_path = data_dir.join("project.sqlite");
    let blob_root = data_dir.join("blobs");
    let (actor, ingest, pool) = IngestActor::open(db_path, blob_root.clone()).expect("ingest open");
    let blobs = Arc::new(BlobStore::open(blob_root).expect("blob store"));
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

    // Spawn the ingest actor on the current runtime.
    tokio::spawn(async move {
        let _ = actor.run().await;
    });

    let compiled = CompiledScope::compile(&ScopeConfig {
        rules: rules.clone(),
    })
    .expect("compile scope");
    let scope = Arc::new(ScopeGuard::new(compiled));

    let send_engine = SendEngine::new(scope.clone()).allow_private_targets(true);
    let repeater = Arc::new(Repeater::new(send_engine.clone(), ingest.clone()));
    let intruder = Arc::new(IntruderStore::new());

    let (event_tx, _) = broadcast::channel(1024);
    let interceptor = Arc::new(Interceptor::new(event_tx.clone()));

    // Scanner with empty check registries — these tests exercise bus wiring,
    // not the checks (those are tested in artemis-scanner-checks).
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
        ingest: ingest.clone(),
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

    // Keep a clone of the ingest sender alive on the harness via `deps` so
    // the mpsc channel doesn't close while the test is running.
    let _ = ingest;

    Harness { deps, temp }
}

/// Seed one fake exchange row directly into SQLite so proxy.list_requests
/// has something to return without needing the proxy actually running.
pub async fn seed_fake_exchange(h: &Harness, host: &str, path: &str, status: u16) -> String {
    use rusqlite::params;
    // Create a request + response blob via BlobStore so FK references
    // (if any) stay valid, then insert the exchanges row by hand.
    let req_bytes = bytes::Bytes::from(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    let resp_bytes = bytes::Bytes::from(format!(
        "HTTP/1.1 {status} OK\r\nContent-Length: 2\r\n\r\nhi"
    ));
    let id = uuid::Uuid::now_v7().to_string();
    let ts = chrono_rfc3339_now();

    // Access the underlying pool via a direct SQLite connection in the
    // temp dir — the history crate doesn't expose a `pool()` accessor so
    // we open our own read/write handle to the same file.
    let db = h.temp.path().join("project.sqlite");
    let conn = rusqlite::Connection::open(&db).expect("sqlite open");

    // Insert the body blobs inline (schema's `*_inline` columns) to avoid
    // depending on the CAS layout.
    conn.execute(
        "INSERT INTO exchanges (
            id, ts, method, scheme, host, port, path,
            status_code, request_size, response_size,
            latency_ms, tool_source, protocol,
            request_inline, response_inline
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![
            id,
            ts,
            "GET",
            "http",
            host,
            80,
            path,
            status as i64,
            req_bytes.len() as i64,
            resp_bytes.len() as i64,
            1u32,
            "proxy",
            "http/1.1",
            req_bytes.as_ref(),
            resp_bytes.as_ref(),
        ],
    )
    .expect("seed exchange");

    id
}

/// Like [`seed_fake_exchange`] but lets the caller pick scheme/port and the
/// method, so the stored raw request can be replayed against a real loopback
/// server (used by the `macros.replay` test). Returns the new exchange id.
pub async fn seed_exchange_at(
    h: &Harness,
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
) -> String {
    use rusqlite::params;
    // A byte-exact request the send engine can replay verbatim.
    let req_bytes = bytes::Bytes::from(format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    ));
    let resp_bytes = bytes::Bytes::from("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    let id = uuid::Uuid::now_v7().to_string();
    let ts = chrono_rfc3339_now();

    let db = h.temp.path().join("project.sqlite");
    let conn = rusqlite::Connection::open(&db).expect("sqlite open");
    conn.execute(
        "INSERT INTO exchanges (
            id, ts, method, scheme, host, port, path,
            status_code, request_size, response_size,
            latency_ms, tool_source, protocol,
            request_inline, response_inline
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![
            id,
            ts,
            method,
            scheme,
            host,
            port as i64,
            path,
            200i64,
            req_bytes.len() as i64,
            resp_bytes.len() as i64,
            1u32,
            "repeater",
            "http/1.1",
            req_bytes.as_ref(),
            resp_bytes.as_ref(),
        ],
    )
    .expect("seed exchange at");

    id
}

fn chrono_rfc3339_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    // Match the format artemis uses elsewhere; the exact value doesn't
    // matter for these tests.
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("1970-01-01T00:00:{:02}Z", d.as_secs() % 60)
}
