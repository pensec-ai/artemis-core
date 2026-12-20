//! `collaborator.*` tools: status, generate_payload, poll, configure.
//!
//! Thin bus wrappers over the OAST [`CollabClient`] held on [`AppDeps`]
//! (an `Arc<Mutex<Arc<dyn CollabClient>>>` so `collaborator.configure` can
//! swap the active client). `configure` is **High** tier (changes
//! egress-adjacent config); the rest are Low/Medium.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_collaborator::{client_for, CollabHealth, CollabMode, FindingHint, Interaction};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

fn health_to_io(h: &CollabHealth) -> (String, Option<String>) {
    match h {
        CollabHealth::Ok => ("ok".to_string(), None),
        CollabHealth::Degraded { reason } => ("degraded".to_string(), Some(reason.clone())),
        CollabHealth::Local => ("local".to_string(), None),
    }
}

fn mode_label(m: &CollabMode) -> &'static str {
    match m {
        CollabMode::Hosted { .. } => "hosted",
        CollabMode::SelfHosted { .. } => "self_hosted",
        CollabMode::LocalOnly => "local",
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct InteractionIO {
    pub id: String,
    pub cid: String,
    pub kind: String,
    pub remote_addr: String,
    pub received_at: String,
    pub query: Option<String>,
}

impl From<&Interaction> for InteractionIO {
    fn from(i: &Interaction) -> Self {
        InteractionIO {
            id: i.id.clone(),
            cid: i.cid.clone(),
            kind: i.kind.as_str().to_string(),
            remote_addr: i.remote_addr.clone(),
            received_at: i.received_at.clone(),
            query: i.query.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// collaborator.status
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CollabStatusArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CollabStatusOut {
    pub mode: String,
    pub health: String,
    pub health_reason: Option<String>,
    pub payloads_issued: usize,
    pub interactions_seen: usize,
}

pub struct CollaboratorStatus;

#[async_trait]
impl ToolHandler<AppDeps> for CollaboratorStatus {
    fn name(&self) -> &'static str {
        "collaborator.status"
    }
    fn description(&self) -> &'static str {
        "OAST status: mode, reachability/health, and payload + interaction counts."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = CollabStatusArgs;
    type Output = CollabStatusOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let client = ctx.state.collaborator.lock().clone();
        let (health, reason) = health_to_io(&client.health().await);
        let mode = mode_label(client.mode()).to_string();
        let payloads = ctx
            .state
            .collab_store
            .list_payloads()
            .map(|p| p.len())
            .unwrap_or(0);
        let interactions = ctx
            .state
            .collab_store
            .list_interactions_since("")
            .map(|i| i.len())
            .unwrap_or(0);
        Ok(CollabStatusOut {
            mode,
            health,
            health_reason: reason,
            payloads_issued: payloads,
            interactions_seen: interactions,
        })
    }
}

// ---------------------------------------------------------------------------
// collaborator.generate_payload
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CollabGenerateArgs {
    /// Rule / check the payload is for (free-text; defaults to "manual").
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub host_target: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub insertion_point: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CollabGenerateOut {
    pub cid: String,
    pub host: String,
    pub http_url: String,
    pub smtp_addr: String,
}

pub struct CollaboratorGeneratePayload;

#[async_trait]
impl ToolHandler<AppDeps> for CollaboratorGeneratePayload {
    fn name(&self) -> &'static str {
        "collaborator.generate_payload"
    }
    fn description(&self) -> &'static str {
        "Mint a unique OAST payload (host / URL / SMTP address) to paste into Repeater or Intruder for manual out-of-band testing."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = CollabGenerateArgs;
    type Output = CollabGenerateOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let hint = FindingHint {
            rule_id: args.rule_id.unwrap_or_else(|| "manual".to_string()),
            host_target: args.host_target.unwrap_or_default(),
            port: args.port.unwrap_or(0),
            path: args.path.unwrap_or_else(|| "/".to_string()),
            insertion_point: args.insertion_point,
        };
        let client = ctx.state.collaborator.lock().clone();
        let payload = client.generate(hint.clone());
        // Persist so the UI can list issued payloads; a store failure is
        // non-fatal (the payload is already minted + returned).
        if let Err(e) = ctx.state.collab_store.save_payload(&payload, &hint) {
            tracing::warn!(error = %e, "collaborator: save_payload failed");
        }
        Ok(CollabGenerateOut {
            cid: payload.cid,
            host: payload.host,
            http_url: payload.http_url,
            smtp_addr: payload.smtp_addr,
        })
    }
}

// ---------------------------------------------------------------------------
// collaborator.poll
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CollabPollArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CollabPollOut {
    pub interactions: Vec<InteractionIO>,
}

pub struct CollaboratorPoll;

#[async_trait]
impl ToolHandler<AppDeps> for CollaboratorPoll {
    fn name(&self) -> &'static str {
        "collaborator.poll"
    }
    fn description(&self) -> &'static str {
        "Pull new OAST interactions (DNS / HTTP / SMTP callbacks) since the last poll — e.g. to check whether an SSRF payload called back."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = CollabPollArgs;
    type Output = CollabPollOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let client = ctx.state.collaborator.lock().clone();
        let interactions = client
            .poll()
            .await
            .map_err(|e| ToolError::internal(format!("collaborator.poll: {e}")))?;
        for i in &interactions {
            if let Err(e) = ctx.state.collab_store.save_interaction(i) {
                tracing::warn!(error = %e, "collaborator: save_interaction failed");
            }
        }
        Ok(CollabPollOut {
            interactions: interactions.iter().map(InteractionIO::from).collect(),
        })
    }
}

// ---------------------------------------------------------------------------
// collaborator.configure
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CollabConfigureArgs {
    /// "hosted" | "self_hosted" | "local".
    pub mode: String,
    /// Hosted: base poll URL.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Self-hosted: OAST domain.
    #[serde(default)]
    pub domain: Option<String>,
    /// Self-hosted: full poll endpoint URL.
    #[serde(default)]
    pub poll_url: Option<String>,
    /// Bearer token (hosted / self-hosted).
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CollabConfigureOut {
    pub mode: String,
    pub health: String,
    pub health_reason: Option<String>,
}

pub struct CollaboratorConfigure;

#[async_trait]
impl ToolHandler<AppDeps> for CollaboratorConfigure {
    fn name(&self) -> &'static str {
        "collaborator.configure"
    }
    fn description(&self) -> &'static str {
        "Set the OAST mode: hosted (base_url + token), self_hosted (domain + poll_url + token), or local (loopback fallback). Changes egress-adjacent config."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = CollabConfigureArgs;
    type Output = CollabConfigureOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let mode = match args.mode.as_str() {
            "local" => CollabMode::LocalOnly,
            "hosted" => CollabMode::Hosted {
                base_url: args
                    .base_url
                    .ok_or_else(|| ToolError::internal("hosted mode requires base_url"))?,
                token: args.token.unwrap_or_default(),
            },
            "self_hosted" => CollabMode::SelfHosted {
                domain: args
                    .domain
                    .ok_or_else(|| ToolError::internal("self_hosted mode requires domain"))?,
                poll_url: args
                    .poll_url
                    .ok_or_else(|| ToolError::internal("self_hosted mode requires poll_url"))?,
                token: args.token.unwrap_or_default(),
            },
            other => {
                return Err(ToolError::internal(format!(
                    "invalid mode {other:?} (expected hosted | self_hosted | local)"
                )))
            }
        };
        let client = client_for(mode)
            .await
            .map_err(|e| ToolError::internal(format!("collaborator.configure: {e}")))?;
        let (health, reason) = health_to_io(&client.health().await);
        let mode_str = mode_label(client.mode()).to_string();
        *ctx.state.collaborator.lock() = client;
        Ok(CollabConfigureOut {
            mode: mode_str,
            health,
            health_reason: reason,
        })
    }
}
