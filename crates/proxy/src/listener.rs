use crate::connect::handle_connection;
use crate::exchange::Shared;
use crate::interceptor::Interceptor;
use anyhow::Result;
use artemis_core::ProxyEvent;
use artemis_history::{IngestHandle, WsFrameStore};
use artemis_scope::ScopeGuard;
use artemis_tls_ca::{LeafMinter, RootCa};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen: SocketAddr,
}

#[derive(Clone)]
pub struct ProxyHandle {
    pub events: broadcast::Sender<ProxyEvent>,
    pub cancel: CancellationToken,
    pub listen: SocketAddr,
}

pub struct ProxyServer {
    cfg: ProxyConfig,
    pub root_ca: Arc<RootCa>,
    pub minter: Arc<LeafMinter>,
    pub scope: Arc<ScopeGuard>,
    pub ingest: IngestHandle,
    pub interceptor: Arc<Interceptor>,
    /// Optional WebSocket frame store. When `None`, the upgrade is still
    /// relayed but per-frame intercept falls back to transparent passthrough.
    pub ws_frames: Option<Arc<WsFrameStore>>,
    /// Bus to publish proxy events on. When `None`, `start` creates a private
    /// one; pass the application's shared bus so the passive scanner (and
    /// plugin passive checks) observe proxied traffic.
    pub events: Option<broadcast::Sender<ProxyEvent>>,
}

impl ProxyServer {
    pub fn new(
        cfg: ProxyConfig,
        root_ca: Arc<RootCa>,
        minter: Arc<LeafMinter>,
        scope: Arc<ScopeGuard>,
        ingest: IngestHandle,
        interceptor: Arc<Interceptor>,
    ) -> Self {
        Self {
            cfg,
            root_ca,
            minter,
            scope,
            ingest,
            interceptor,
            ws_frames: None,
            events: None,
        }
    }

    /// Publish proxy events on `events` (typically the app-wide bus) instead of
    /// a private channel. `ProxyHandle::events` is then that same sender.
    pub fn with_events(mut self, events: broadcast::Sender<ProxyEvent>) -> Self {
        self.events = Some(events);
        self
    }

    /// Attach a `WsFrameStore` so the proxy persists individual WebSocket
    /// frames for later inspection.
    pub fn with_ws_frames(mut self, store: Arc<WsFrameStore>) -> Self {
        self.ws_frames = Some(store);
        self
    }

    pub async fn start(self) -> Result<ProxyHandle> {
        let listen = self.cfg.listen;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AddrInUse => {
                    anyhow::anyhow!("{listen} is already in use by another program.")
                }
                _ => anyhow::anyhow!("Could not listen on {listen}: {e}"),
            })?;
        let listen = listener.local_addr()?;
        // 16k events of headroom — at ~4 events per exchange that absorbs a
        // ~4k-request burst before the oldest get dropped. ProxyEvent is
        // ~200 bytes, so the capacity is memory-cheap.
        let tx = self
            .events
            .clone()
            .unwrap_or_else(|| broadcast::channel::<ProxyEvent>(16 * 1024).0);
        let cancel = CancellationToken::new();
        let handle = ProxyHandle {
            events: tx.clone(),
            cancel: cancel.clone(),
            listen,
        };

        let _ = tx.send(ProxyEvent::ProxyStarted {
            listen: listen.to_string(),
        });
        tracing::info!(%listen, "artemis proxy listening");

        let root_ca = self.root_ca;
        let minter = self.minter;
        let shared = Shared {
            scope: self.scope,
            ingest: self.ingest,
            interceptor: self.interceptor,
            ws_frames: self.ws_frames,
            events: tx.clone(),
        };
        let token = cancel.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => {
                        let _ = tx.send(ProxyEvent::ProxyStopped);
                        tracing::info!("proxy cancelled");
                        return;
                    }
                    accept = listener.accept() => {
                        match accept {
                            Ok((stream, peer)) => {
                                let minter = minter.clone();
                                let shared = shared.clone();
                                let _ca = root_ca.clone();
                                stream.set_nodelay(true).ok();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_connection(stream, minter, shared).await {
                                        tracing::warn!(%peer, error = %e, "connection error");
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "accept failed");
                            }
                        }
                    }
                }
            }
        });

        Ok(handle)
    }
}
