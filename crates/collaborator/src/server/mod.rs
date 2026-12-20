pub mod dns;
pub mod http;
pub mod smtp;

use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::{CollabStore, Interaction, InteractionKind, Recorder};

/// Shared state every listener and the poll API hold a (cheap) clone of.
#[derive(Clone)]
pub struct Shared {
    /// In-memory monotonic interaction log backing the poll API.
    pub recorder: Arc<Recorder>,
    /// The OAST base domain (`oast.example.net`).
    pub domain: Arc<String>,
    /// Bearer token the poll API requires.
    pub token: Arc<String>,
    /// IPv4 address the DNS responder hands back for `A` queries (the
    /// server's own public IP in production).
    pub resolve_ip: Ipv4Addr,
    /// Optional durable store; interactions are mirrored here when set.
    pub store: Option<CollabStore>,
}

impl Shared {
    /// Build shared state with an empty in-memory recorder.
    pub fn new(domain: impl Into<String>, token: impl Into<String>) -> Self {
        Shared {
            recorder: Arc::new(Recorder::new()),
            domain: Arc::new(domain.into()),
            token: Arc::new(token.into()),
            resolve_ip: Ipv4Addr::LOCALHOST,
            store: None,
        }
    }

    /// Set the IPv4 address DNS `A` answers point at.
    pub fn with_resolve_ip(mut self, ip: Ipv4Addr) -> Self {
        self.resolve_ip = ip;
        self
    }

    /// Attach a durable store; interactions are mirrored into it.
    pub fn with_store(mut self, store: CollabStore) -> Self {
        self.store = Some(store);
        self
    }

    /// Record an interaction into the recorder and (if configured) the
    /// durable store.
    pub fn record(
        &self,
        cid: String,
        kind: InteractionKind,
        remote_addr: String,
        query: Option<String>,
        raw_request_b64: Option<String>,
    ) -> Interaction {
        let interaction = self
            .recorder
            .record(cid, kind, remote_addr, query, raw_request_b64);
        if let Some(store) = &self.store {
            if let Err(e) = store.save_interaction(&interaction) {
                tracing::warn!(error = %e, "failed to persist interaction");
            }
        }
        interaction
    }
}

pub use dns::serve_dns;
pub use http::{serve_http_recorder, serve_poll_api};
pub use smtp::serve_smtp;
