//! Plugin-host wiring: the `HostServices` implementation backed by
//! the live Artemis runtime, and a helper the drivers (desktop-app, quiver)
//! call to construct the [`PluginHost`] over the real `ToolRegistry` and set it
//! on the shared `plugin_host` cell.
//!
//! The host is built in the driver layer (not in `Artemis::bootstrap`) because
//! it needs the `ToolRegistry`, which is assembled there. Once built, it is
//! `set` on the `Arc<OnceLock<..>>` that every `AppDeps` shares, so the
//! `plugins.*` bus tools can reach it.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use artemis_capability_bus::{ApprovalGateway, ToolRegistry};
use artemis_core::event::ProxyEvent;
use artemis_core::ToolSource;
use artemis_history::HistoryStore;
use artemis_plugins_api::{CheckKind, InspectExchangeParams};
use artemis_plugins_host::{HostServices, PluginHost};
use artemis_sendengine::{SendEngine, SendRequest};
use artemis_tools::AppDeps;
use base64::Engine as _;
use bytes::Bytes;
use tokio::sync::broadcast;

use crate::Artemis;

/// `HostServices` backed by the Artemis runtime: `send` goes through the
/// scope-gated `SendEngine`, `call_tool` re-enters the bus dispatch (gateway +
/// audit), and `add_finding` routes through the `FindingStore`.
pub struct AppHostServices {
    deps: Arc<AppDeps>,
    registry: Arc<ToolRegistry<AppDeps>>,
    gateway: Arc<dyn ApprovalGateway>,
    send: SendEngine,
}

#[async_trait::async_trait]
impl HostServices for AppHostServices {
    async fn send(&self, req: serde_json::Value) -> Result<serde_json::Value> {
        // Guest request shape: { scheme, host, port, raw_b64, timeout_ms? }.
        let scheme = req["scheme"].as_str().unwrap_or("https").to_string();
        let host = req["host"]
            .as_str()
            .ok_or_else(|| anyhow!("send: missing host"))?
            .to_string();
        let port = req["port"].as_u64().unwrap_or(443) as u16;
        let raw_b64 = req["raw_b64"]
            .as_str()
            .ok_or_else(|| anyhow!("send: missing raw_b64"))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(raw_b64)
            .map_err(|e| anyhow!("send: bad raw_b64: {e}"))?;
        let timeout =
            std::time::Duration::from_millis(req["timeout_ms"].as_u64().unwrap_or(20_000));

        // Scope is enforced inside SendEngine::send; a plugin cannot bypass it.
        let resp = self
            .send
            .send(SendRequest {
                scheme,
                host,
                port,
                raw: Bytes::from(raw),
                timeout,
                source: ToolSource::Plugin {
                    id: "plugin".to_string(),
                },
                session_rule: None,
            })
            .await?;
        Ok(serde_json::json!({
            "status": resp.status,
            "raw_b64": base64::engine::general_purpose::STANDARD.encode(&resp.raw),
            "latency_ms": resp.latency_ms,
        }))
    }

    async fn call_tool(&self, name: &str, args: serde_json::Value) -> Result<serde_json::Value> {
        self.registry
            .dispatch(
                name,
                args,
                &self.deps,
                self.gateway.as_ref(),
                "plugin",
                "plugin",
            )
            .await
            .map_err(|e| anyhow!(e.to_string()))
    }

    fn add_finding(&self, finding: artemis_findings::Finding) -> Result<()> {
        self.deps.findings.upsert(&finding).map(|_| ())
    }
}

/// Build the plugin host over the live registry and set it on the shared
/// `plugin_host` cell. Idempotent: a second call is a no-op (the cell is
/// already set). Called by each driver after `register_all`.
pub fn init_plugin_host(
    artemis: &Artemis,
    deps: Arc<AppDeps>,
    registry: Arc<ToolRegistry<AppDeps>>,
    gateway: Arc<dyn ApprovalGateway>,
    plugin_dir: PathBuf,
) {
    let services = Arc::new(AppHostServices {
        deps,
        registry: registry.clone(),
        gateway,
        send: artemis.send_engine.clone(),
    });
    let host = Arc::new(PluginHost::new(registry, services, plugin_dir));
    if artemis.plugin_host.set(host.clone()).is_ok() {
        spawn_plugin_passive_driver(
            host,
            artemis.history.clone(),
            artemis.scanner.clone(),
            artemis.event_bus.subscribe(),
        );
    }
}

/// Feed every completed proxied exchange to the loaded plugins' passive checks
/// — the plugin counterpart of the scanner's own passive driver, sharing its
/// on/off switch (`scanner.passive_enable`). Exchange bytes are only loaded
/// when some plugin actually registered a passive check; a failing check is
/// logged by the host and never stops the driver.
fn spawn_plugin_passive_driver(
    host: Arc<PluginHost<AppDeps>>,
    history: HistoryStore,
    scanner: Arc<artemis_scanner::Scanner>,
    mut events: broadcast::Receiver<ProxyEvent>,
) {
    tauri::async_runtime::spawn(async move {
        loop {
            match events.recv().await {
                Ok(ProxyEvent::ExchangeComplete { id, .. }) => {
                    if !scanner.passive_enabled() || !host.has_checks(CheckKind::Passive).await {
                        continue;
                    }
                    let key = id.to_string();
                    // The proxy announces completion before history is flushed.
                    if !artemis_scanner::passive::await_persisted(&history, &key).await {
                        tracing::warn!(exchange = %id, "plugin passive checks: exchange never reached history");
                        continue;
                    }
                    match passive_input(&history, &key) {
                        Ok(Some(input)) => {
                            host.run_passive_checks(&input).await;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(exchange = %id, error = %e, "plugin passive checks: cannot load exchange");
                        }
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(
                        dropped = n,
                        "plugin passive driver lagged behind proxy events"
                    );
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

/// Build the `run_check` input for a passive check from a recorded exchange:
/// its raw bytes (base64) plus the connection metadata the bytes don't carry.
fn passive_input(history: &HistoryStore, id: &str) -> Result<Option<InspectExchangeParams>> {
    let Some(summary) = history.get_summary(id)? else {
        return Ok(None);
    };
    let b64 = |b: bytes::Bytes| base64::engine::general_purpose::STANDARD.encode(&b);
    Ok(Some(InspectExchangeParams {
        exchange_id: id.to_string(),
        request_b64: history.get_request(id)?.map(b64),
        response_b64: history.get_response(id)?.map(b64),
        scheme: Some(summary.scheme),
        host: Some(summary.host),
        port: Some(summary.port),
    }))
}

/// The default on-disk plugin directory for a data dir.
pub fn plugin_dir(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("plugins")
}
