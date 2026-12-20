//! Headless Artemis: runs the proxy + ingest pipeline without a UI.
//!
//! Useful for CI, smoke testing, and embedding in agent contexts.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use artemis_core::ProxyEvent;
use artemis_history::{BlobStore, HistoryStore, IngestActor};
use artemis_proxy::{Interceptor, ProxyConfig, ProxyServer};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_tls_ca::{default_data_dir, LeafMinter, RootCa};
use tokio::sync::broadcast;
use tracing_subscriber::EnvFilter;

const HELP: &str = "\
Intercepting proxy without a UI. Records traffic until interrupted.

Usage: artemis-headless [--help | --version]

Environment:
  ARTEMIS_LISTEN    Address to listen on (default 127.0.0.1:8080)
  ARTEMIS_DATA_DIR  Directory for the CA, history and bodies
  RUST_LOG          Log filter";

#[tokio::main]
async fn main() -> Result<()> {
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "-h" | "--help" => println!("{HELP}"),
            "-V" | "--version" => println!("artemis-headless {}", env!("CARGO_PKG_VERSION")),
            _ => anyhow::bail!("unknown argument {arg:?}; see --help"),
        }
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,artemis=debug")),
        )
        .init();

    let _ = rustls::crypto::ring::default_provider().install_default();

    let data_dir: PathBuf = std::env::var("ARTEMIS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_data_dir().join("headless"));
    artemis_tls_ca::create_data_dir(&data_dir)?;

    let listen: SocketAddr = match std::env::var("ARTEMIS_LISTEN") {
        Ok(s) => s
            .parse()
            .with_context(|| format!("ARTEMIS_LISTEN must be an ip:port address, got {s:?}"))?,
        Err(_) => SocketAddr::from(([127, 0, 0, 1], 8080)),
    };
    if !listen.ip().is_loopback() {
        eprintln!(
            "artemis-headless: WARNING binding proxy to non-loopback {listen} — this exposes the \
             intercepting proxy (and captured traffic) to the network. Use 127.0.0.1 unless you \
             intend remote access and have firewalled it."
        );
    }

    let root_ca = Arc::new(RootCa::load_or_create(&data_dir)?);
    let minter = Arc::new(LeafMinter::new(root_ca.clone()));
    let scope = Arc::new(ScopeGuard::default());

    // Record every host.
    let allow_all = ScopeRule {
        include: true,
        host_suffix: Some(String::new()),
        host_regex: None,
        path_prefix: None,
        https_only: false,
    };
    let compiled = CompiledScope::compile(&ScopeConfig {
        rules: vec![allow_all],
    })?;
    scope.replace(compiled);

    let db_path = data_dir.join("project.sqlite");
    let blob_root = data_dir.join("blobs");
    let (actor, ingest, pool) = IngestActor::open(db_path, blob_root.clone())?;
    let blobs = Arc::new(BlobStore::open(blob_root)?);
    let _history = HistoryStore::new(pool, blobs);
    tokio::spawn(async move {
        if let Err(e) = actor.run().await {
            tracing::error!("ingest actor exited: {e}");
        }
    });

    let (bus, _) = broadcast::channel::<ProxyEvent>(256);
    let interceptor = Arc::new(Interceptor::new(bus));
    let server = ProxyServer::new(
        ProxyConfig { listen },
        root_ca,
        minter,
        scope,
        ingest,
        interceptor,
    );
    let handle = server.start().await?;
    tracing::info!(listen = %handle.listen, "artemis-headless ready");

    tokio::signal::ctrl_c().await?;
    handle.cancel.cancel();
    Ok(())
}
