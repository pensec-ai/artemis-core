pub mod correlate;
pub mod local;
pub mod payload;
pub mod poll;
pub mod recorder;
pub mod store;

#[cfg(feature = "server")]
pub mod server;

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use correlate::{Correlator, Pending};
pub use local::LocalCollab;
pub use payload::{parse_cid_from_qname, parse_cid_from_rcpt, Payload};
pub use poll::PollClient;
pub use recorder::Recorder;
pub use store::{CollabStore, PayloadRow};

/// How the OAST path is wired up. The client degrades honestly: with no
/// public infrastructure configured it falls back to [`CollabMode::LocalOnly`],
/// which can only observe *same-host* callbacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CollabMode {
    /// A project- or vendor-run public instance (like Burp's default
    /// `collaborator.net`). Zero setup; callbacks transit a shared server.
    Hosted {
        /// Base URL of the hosted poll API, e.g. `https://oast.example.net`.
        base_url: String,
        /// Bearer token authorising this operator's poll requests.
        token: String,
    },
    /// The operator runs [`bin/collaborator-server`](../collaborator_server)
    /// on their own registered domain with authoritative DNS. Interaction
    /// data never leaves operator infrastructure.
    SelfHosted {
        /// The base OAST domain, e.g. `oast.example.net`, used as the
        /// right-hand side of minted payloads.
        domain: String,
        /// Full URL of the poll endpoint, e.g.
        /// `https://oast.example.net/poll`.
        poll_url: String,
        /// Bearer token authorising poll requests.
        token: String,
    },
    /// No public infrastructure. Loopback listeners only; external
    /// out-of-band callbacks are *uncatchable* and blind checks stay
    /// `Tentative`. The honest default when nothing is configured.
    LocalOnly,
}

/// What kind of inbound interaction a callback was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionKind {
    /// A DNS query for `<cid>.<domain>`.
    Dns,
    /// A plaintext HTTP request.
    Http,
    /// A TLS HTTP request.
    Https,
    /// An SMTP transaction addressed to `<cid>@<domain>`.
    Smtp,
}

impl InteractionKind {
    /// Lowercase wire / storage token.
    pub fn as_str(&self) -> &'static str {
        match self {
            InteractionKind::Dns => "dns",
            InteractionKind::Http => "http",
            InteractionKind::Https => "https",
            InteractionKind::Smtp => "smtp",
        }
    }

    /// Inverse of [`InteractionKind::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "dns" => InteractionKind::Dns,
            "http" => InteractionKind::Http,
            "https" => InteractionKind::Https,
            "smtp" => InteractionKind::Smtp,
            _ => return None,
        })
    }
}

/// A single inbound callback recorded by the server (or the loopback
/// fallback). `id` is server-assigned and monotonically increasing, so it
/// doubles as the poll cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interaction {
    /// Server-assigned, monotonic. Used as the poll cursor.
    pub id: String,
    /// Correlation id parsed from the queried hostname / SMTP recipient.
    pub cid: String,
    /// Protocol the callback arrived over.
    pub kind: InteractionKind,
    /// Source address — the target that called back.
    pub remote_addr: String,
    /// When the interaction was recorded (unix seconds.millis).
    pub received_at: String,
    /// DNS qname (+ type) for DNS interactions.
    pub query: Option<String>,
    /// Raw HTTP head+body or SMTP transcript, base64-encoded.
    pub raw_request_b64: Option<String>,
}

/// Reachability of the OAST path right now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CollabHealth {
    /// The poll API responded and the path is believed reachable.
    Ok,
    /// Configured, but the poll API is not currently reachable.
    Degraded {
        /// Human-readable reason.
        reason: String,
    },
    /// Loopback-only fallback; external callbacks are not observable.
    Local,
}

/// What a `cid` is bound to: enough to reconstruct (or upgrade) the
/// originating finding when a callback arrives. Mirrors the
/// `collab_payloads` columns.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingHint {
    /// The check / rule that minted the payload, e.g. `ssrf-oob`.
    pub rule_id: String,
    /// The scan target the payload was injected against.
    pub host_target: String,
    /// Target port.
    pub port: u16,
    /// Target request path.
    pub path: String,
    /// Which insertion point carried the payload (param name, header, …).
    pub insertion_point: Option<String>,
}

/// The OAST client surface. Implemented by [`PollClient`] (hosted /
/// self-hosted) and [`LocalCollab`] (loopback fallback).
#[async_trait]
pub trait CollabClient: Send + Sync {
    /// The mode this client is operating in.
    fn mode(&self) -> &CollabMode;

    /// Mint a fresh payload bound to one check × insertion-point and
    /// register its `cid` with the internal [`Correlator`].
    fn generate(&self, hint: FindingHint) -> Payload;

    /// Pull interactions newer than the stored cursor.
    async fn poll(&self) -> anyhow::Result<Vec<Interaction>>;

    /// Is the OAST path actually reachable right now?
    async fn health(&self) -> CollabHealth;
}

/// Build the appropriate [`CollabClient`] for a mode.
pub async fn client_for(mode: CollabMode) -> anyhow::Result<Arc<dyn CollabClient>> {
    Ok(match mode {
        CollabMode::LocalOnly => Arc::new(LocalCollab::start().await?),
        other => Arc::new(PollClient::new(other)?),
    })
}
