//! ipc wiring for the Copilot agent — multi-provider.
//!
//! `AgentManager` holds the live sessions and an **in-memory** key map; the
//! non-secret provider *config* lives in the SQLite `llm_providers` table via
//! [`AgentStore`]. API keys are NEVER persisted (SECURITY.md: "key is
//! memory-only, never persisted"): seeded from the environment at startup and
//! set at runtime via `provider_upsert`. Persistence rides on the event stream,
//! keeping the `artemis-agent` crate storage-agnostic.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use artemis_agent::capability::CapabilitySet;
use artemis_agent::provider::anthropic::AnthropicProvider;
use artemis_agent::provider::openai::{OpenAiProvider, Variant};
use artemis_agent::provider::pricing;
use artemis_agent::provider::{
    static_models_for_kind, AgentRequest, Capabilities, CompatFlags, EgressGuard, Message,
    ProviderError, ProviderEvent, ProviderKind, Role, Secret, UsageReport,
};
use artemis_agent::session::TokenBudget;
use artemis_agent::{AgentEvent, AgentRunner, AgentSession, LlmProvider};
use artemis_capability_bus::ToolRegistry;
use artemis_history::AgentStore;
use artemis_tools::AppDeps;
use async_trait::async_trait;
use dashmap::DashMap;
use futures::stream::{BoxStream, StreamExt};
use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::State;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::mcp::GuiApprovalGateway;
use crate::Artemis;

/// Default model when the UI doesn't specify one.
const DEFAULT_MODEL: &str = "claude-opus-4-8";
/// Stable ids for the env-seeded default provider configs, so startup
/// seeding is idempotent across restarts (no duplicate rows accrue).
const DEFAULT_ANTHROPIC_ID: &str = "default-anthropic";
const DEFAULT_OPENAI_ID: &str = "default-openai";
const DEFAULT_OPENROUTER_ID: &str = "default-openrouter";
const DEFAULT_OLLAMA_ID: &str = "default-ollama";
const DEFAULT_LMSTUDIO_ID: &str = "default-lmstudio";

/// Live agent state held in Tauri state.
pub struct AgentManager {
    /// Non-secret provider config lives in SQLite; this is the same pool the
    /// `Artemis` runtime holds, so reads see writes from either path.
    store: AgentStore,
    /// In-memory API keys, keyed by provider id. NEVER persisted.
    keys: DashMap<String, Secret>,
    /// Chats in use since launch; see [`AgentManager::live_session`].
    sessions: DashMap<Uuid, Arc<AsyncMutex<AgentSession>>>,
    cancels: DashMap<Uuid, CancellationToken>,
    /// Lock-free handle on each live session's `TokenBudget` (the same `Arc`
    /// the session holds), so the cost meter can read totals without locking
    /// a session that may be mid-turn. Kept in sync on create / caps-update /
    /// delete.
    budgets: DashMap<Uuid, Arc<TokenBudget>>,
}

impl AgentManager {
    /// Construct, seeding keys from `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`
    /// in the process environment. Always bootstraps a default Anthropic
    /// provider config so a fresh install has something in the dropdown.
    pub fn new(store: AgentStore) -> Self {
        let anthropic = std::env::var("ANTHROPIC_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty());
        let openai = std::env::var("OPENAI_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty());
        Self::new_with_env(store, anthropic, openai)
    }

    /// Core constructor with explicit env keys (keeps the env-seeding logic
    /// testable without mutating the process environment).
    pub fn new_with_env(
        store: AgentStore,
        anthropic_key: Option<String>,
        openai_key: Option<String>,
    ) -> Self {
        let mgr = AgentManager {
            store,
            keys: DashMap::new(),
            sessions: DashMap::new(),
            cancels: DashMap::new(),
            budgets: DashMap::new(),
        };

        // Bootstrap a default Anthropic provider config so the UI always has
        // a usable default even on a fresh install. Idempotent (fixed id).
        let have_anthropic = mgr
            .list_provider_rows()
            .iter()
            .any(|p| p.kind == "anthropic");
        if !have_anthropic {
            let _ = mgr.store.upsert_provider(
                DEFAULT_ANTHROPIC_ID,
                "anthropic",
                "Anthropic",
                None,
                DEFAULT_MODEL,
                "{}",
            );
        }

        // Also bootstrap a default OpenAI provider config so the picker offers
        // it (and its models) out of the box, without requiring an env key or a
        // separate "add provider" step. It stays keyless until the operator
        // sets one inline in the Copilot. Idempotent (fixed id).
        let have_openai = mgr.list_provider_rows().iter().any(|p| p.kind == "openai");
        if !have_openai {
            let _ = mgr.store.upsert_provider(
                DEFAULT_OPENAI_ID,
                "openai",
                "OpenAI",
                None,
                "gpt-4o",
                &serde_json::to_string(&CompatFlags {
                    native_tool_use: true,
                    streaming: true,
                    prompt_caching: true,
                })
                .unwrap_or_else(|_| "{}".into()),
            );
        }

        // Bootstrap OpenAI-compatible presets so local models (Ollama, LM
        // Studio) and OpenRouter are offered from the picker with the right
        // base URL already filled in — no "add provider" step. Local endpoints
        // work keyless and offline; OpenRouter stays keyless until a key is
        // set. Tool-use goes through the text-tool shim (native_tool_use=false)
        // so even models without OpenAI-style function calling still work.
        // Idempotent (fixed ids).
        let existing: std::collections::HashSet<String> =
            mgr.list_provider_rows().into_iter().map(|p| p.id).collect();
        let compat_flags = serde_json::to_string(&CompatFlags {
            native_tool_use: false,
            streaming: true,
            prompt_caching: false,
        })
        .unwrap_or_else(|_| "{}".into());
        for (id, name, base, model) in [
            (
                DEFAULT_OPENROUTER_ID,
                "OpenRouter",
                "https://openrouter.ai/api/v1",
                "openai/gpt-4o",
            ),
            (
                DEFAULT_OLLAMA_ID,
                "Ollama (local)",
                "http://localhost:11434/v1",
                "llama3.1",
            ),
            (
                DEFAULT_LMSTUDIO_ID,
                "LM Studio (local)",
                "http://localhost:1234/v1",
                "",
            ),
        ] {
            if !existing.contains(id) {
                let _ = mgr.store.upsert_provider(
                    id,
                    "openai_compat",
                    name,
                    Some(base),
                    model,
                    &compat_flags,
                );
            }
        }

        // Seed any env-provided keys into memory against the matching bootstrap
        // config. Both provider rows now always exist, so this only attaches
        // the key (never creates a row).
        if let Some(k) = anthropic_key {
            if let Some(pid) = mgr
                .list_provider_rows()
                .into_iter()
                .find(|p| p.kind == "anthropic")
                .map(|p| p.id)
            {
                mgr.keys.insert(pid, Secret::new(k));
            }
        }
        if let Some(k) = openai_key {
            if let Some(pid) = mgr
                .list_provider_rows()
                .into_iter()
                .find(|p| p.kind == "openai")
                .map(|p| p.id)
            {
                mgr.keys.insert(pid, Secret::new(k));
            }
        }

        mgr
    }

    fn list_provider_rows(&self) -> Vec<artemis_history::LlmProviderRow> {
        self.store.list_providers().unwrap_or_default()
    }

    /// The static model catalogue for a configured provider, derived from its
    /// kind. Used by the picker when the provider has no key yet (so the list
    /// still populates), and as a fallback when a live fetch yields nothing.
    pub fn static_models_for(&self, provider_id: &str) -> Vec<String> {
        self.list_provider_rows()
            .into_iter()
            .find(|p| p.id == provider_id)
            .and_then(|p| parse_kind(&p.kind))
            .map(static_models_for_kind)
            .unwrap_or_default()
    }

    /// Record a session's manual airgap request (the caps toggle). This only
    /// raises the floor: the effective value is still OR'd with the session's
    /// engagement airgap at turn time, so this can never lower a mandated
    /// airgap — and, being per session, never affects another session.
    pub fn set_session_airgap(&self, session_id: Uuid, on: bool) -> Result<(), String> {
        self.store
            .set_session_airgap(&session_id.to_string(), on)
            .map_err(|e| e.to_string())
    }

    /// The in-memory chat for `session_id`, loaded from the store on first use
    /// so chats from earlier launches can continue.
    fn live_session(&self, session_id: &str) -> Result<Arc<AsyncMutex<AgentSession>>, String> {
        let id = Uuid::parse_str(session_id).map_err(|e| e.to_string())?;
        if let Some(s) = self.sessions.get(&id) {
            return Ok(s.clone());
        }
        let row = self
            .store
            .get_session(session_id)
            .map_err(|e| e.to_string())?
            .ok_or("unknown session")?;
        let mut messages = Vec::new();
        for m in self
            .store
            .load_messages(session_id)
            .map_err(|e| e.to_string())?
        {
            messages.push(Message {
                role: match m.role.as_str() {
                    "assistant" => Role::Assistant,
                    "tool" => Role::Tool,
                    _ => Role::User,
                },
                content: serde_json::from_str(&m.content)
                    .map_err(|e| format!("stored message {} is unreadable: {e}", m.seq))?,
            });
        }
        let budget = TokenBudget::with_caps(row.max_output.unwrap_or(0), row.max_cost_usd);
        budget.record(&UsageReport {
            input_tokens: row.tokens_in.try_into().unwrap_or(u32::MAX),
            output_tokens: row.tokens_out.try_into().unwrap_or(u32::MAX),
            estimated_cost_usd: row.cost_usd,
            ..Default::default()
        });
        // `agent_send_turn` sets the system prompt before every turn.
        let mut session = AgentSession::new(&row.model, &row.provider, String::new());
        session.id = id;
        session.messages = messages;
        session.budget = Arc::new(budget);
        // A concurrent call may have loaded it first; keep whichever is in the map.
        let live = self.sessions.entry(id).or_insert_with(|| {
            self.budgets.insert(id, session.budget.clone());
            Arc::new(AsyncMutex::new(session))
        });
        Ok(live.clone())
    }

    /// The authoritative airgap for a session's NEXT turn: the engagement
    /// airgap "floor" OR the session's manual toggle. Read when the turn builds
    /// its provider, so there is no shared mutable airgap state for concurrent
    /// sessions to race over.
    pub fn effective_airgap(&self, session_id: &str) -> bool {
        // An unreadable setting counts as airgapped.
        let Ok(row) = self.store.get_session(session_id) else {
            return true;
        };
        let manual = row.as_ref().is_some_and(|r| r.airgap);
        let floor = self
            .store
            .current_or_default_engagement(row.as_ref().and_then(|r| r.engagement_id.as_deref()))
            .map(|e| e.airgap)
            .unwrap_or(true);
        floor || manual
    }

    /// Set the in-memory key for a provider id (never persisted).
    pub fn set_key(&self, provider_id: impl Into<String>, key: Secret) {
        self.keys.insert(provider_id.into(), key);
    }

    /// Whether any configured provider currently holds a key in memory.
    pub fn has_key(&self) -> bool {
        !self.keys.is_empty()
    }

    fn key(&self, provider_id: &str) -> Option<Secret> {
        self.keys.get(provider_id).map(|s| s.clone())
    }

    /// The provider id to use when a session doesn't name one: the first
    /// provider that holds a key, else the first anthropic config, else any.
    fn default_provider_id(&self) -> Option<String> {
        let rows = self.list_provider_rows();
        rows.iter()
            .find(|p| self.keys.contains_key(&p.id))
            .map(|p| p.id.clone())
            .or_else(|| {
                rows.iter()
                    .find(|p| p.kind == "anthropic")
                    .map(|p| p.id.clone())
            })
            .or_else(|| rows.first().map(|p| p.id.clone()))
    }

    /// Public view of all configured providers + whether a key is loaded.
    pub fn provider_infos(&self) -> Vec<ProviderInfo> {
        self.list_provider_rows()
            .into_iter()
            .map(|p| {
                let flags: CompatFlags = serde_json::from_str(&p.flags).unwrap_or_default();
                ProviderInfo {
                    has_key: self.keys.contains_key(&p.id),
                    id: p.id,
                    kind: p.kind,
                    name: p.name,
                    base_url: p.base_url,
                    default_model: p.default_model,
                    flags,
                }
            })
            .collect()
    }

    /// Persist a provider config (never the key) and, if a key was supplied,
    /// stash it in memory. Returns the provider id.
    pub fn upsert_provider(&self, cfg: ProviderUpsertArgs) -> Result<String, String> {
        let id = cfg
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let kind = kind_str(cfg.kind);
        let flags = cfg.flags.unwrap_or_default();
        let flags_json = serde_json::to_string(&flags).map_err(|e| e.to_string())?;
        self.store
            .upsert_provider(
                &id,
                kind,
                &cfg.name,
                cfg.base_url.as_deref(),
                &cfg.default_model,
                &flags_json,
            )
            .map_err(|e| e.to_string())?;
        if let Some(k) = cfg.api_key.filter(|s| !s.is_empty()) {
            self.keys.insert(id.clone(), Secret::new(k));
        }
        Ok(id)
    }

    /// Remove a provider config and drop its in-memory key.
    pub fn remove_provider(&self, id: &str) -> Result<(), String> {
        self.store.remove_provider(id).map_err(|e| e.to_string())?;
        self.keys.remove(id);
        Ok(())
    }

    /// Build a live `LlmProvider` from a provider id's stored config + the
    /// in-memory key, with a **fresh** [`EgressGuard`] configured for THIS
    /// turn's `airgap` (airgap + SSRF applies to every provider kind, Anthropic
    /// included). Because each turn gets its own guard, one session's airgap
    /// can never affect another's — there is no shared mutable airgap state.
    /// The result is wrapped so per-step usage carries a pricing-derived cost
    /// (Anthropic's wire format doesn't report one).
    pub fn build_provider_for(
        &self,
        provider_id: &str,
        airgap: bool,
    ) -> Result<Arc<dyn LlmProvider>, String> {
        let row = self
            .list_provider_rows()
            .into_iter()
            .find(|p| p.id == provider_id)
            .ok_or_else(|| format!("provider id {provider_id} not configured"))?;
        let kind =
            parse_kind(&row.kind).ok_or_else(|| format!("unknown provider kind {:?}", row.kind))?;
        let key = self.key(provider_id);
        let flags: CompatFlags = serde_json::from_str(&row.flags).unwrap_or_default();

        // Per-turn guard: carries this session's effective airgap only. Never
        // shared with, or mutated by, any other session.
        let guard = EgressGuard::shared();
        guard.set_airgap(airgap);

        let inner: Arc<dyn LlmProvider> = match kind {
            ProviderKind::Anthropic => {
                let key = key.ok_or_else(|| "no api key set for provider".to_string())?;
                Arc::new(
                    AnthropicProvider::new(key, row.base_url.clone(), guard)
                        .map_err(|e| e.to_string())?,
                )
            }
            ProviderKind::Openai => {
                let key = key.ok_or_else(|| "no api key set for provider".to_string())?;
                let base = row
                    .base_url
                    .as_deref()
                    .unwrap_or("https://api.openai.com/v1");
                let base = url::Url::parse(base).map_err(|e| e.to_string())?;
                Arc::new(
                    OpenAiProvider::new(Some(key), base, Variant::OpenAi, flags, guard)
                        .map_err(|e| e.to_string())?,
                )
            }
            ProviderKind::OpenaiCompat => {
                let base = row
                    .base_url
                    .as_deref()
                    .ok_or_else(|| "openai-compat provider requires a base_url".to_string())?;
                let base = url::Url::parse(base).map_err(|e| e.to_string())?;
                Arc::new(
                    OpenAiProvider::new(key, base, Variant::OpenaiCompat, flags, guard)
                        .map_err(|e| e.to_string())?,
                )
            }
        };

        Ok(Arc::new(CostingProvider {
            inner,
            provider_kind: kind.as_str().to_string(),
        }))
    }
}

/// Wraps a provider so every `Usage` event carries a pricing-derived
/// `estimated_cost_usd`, computed from [`pricing::cost_usd`]. This lets the
/// run loop's `TokenBudget` accrue a meaningful cost (and enforce cost caps)
/// even for providers — such as Anthropic — whose wire protocol reports no
/// dollar figure. Everything else delegates to the inner provider.
struct CostingProvider {
    inner: Arc<dyn LlmProvider>,
    provider_kind: String,
}

#[async_trait]
impl LlmProvider for CostingProvider {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn stream(
        &self,
        req: AgentRequest,
        cancel: CancellationToken,
    ) -> Result<BoxStream<'static, ProviderEvent>, ProviderError> {
        let model = req.model.clone();
        let kind = self.provider_kind.clone();
        let inner = self.inner.stream(req, cancel).await?;
        let mapped = inner.map(move |ev| match ev {
            ProviderEvent::Usage(mut u) => {
                u.estimated_cost_usd = pricing::cost_usd(&kind, &model, &u);
                ProviderEvent::Usage(u)
            }
            other => other,
        });
        Ok(mapped.boxed())
    }
    async fn smoke(&self, model: &str) -> Result<(), ProviderError> {
        self.inner.smoke(model).await
    }
    async fn list_models(&self) -> Result<Vec<String>, ProviderError> {
        self.inner.list_models().await
    }
}

fn kind_str(k: ProviderKind) -> &'static str {
    match k {
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::Openai => "openai",
        ProviderKind::OpenaiCompat => "openai_compat",
    }
}

fn parse_kind(s: &str) -> Option<ProviderKind> {
    match s {
        "anthropic" => Some(ProviderKind::Anthropic),
        "openai" => Some(ProviderKind::Openai),
        "openai_compat" | "openai-compat" => Some(ProviderKind::OpenaiCompat),
        _ => None,
    }
}

// --- DTOs ------------------------------------------------------------------

/// Arguments for [`provider_upsert`]. `api_key` is never persisted; when
/// present it is stashed in the in-memory key map only.
///
/// `Debug` is implemented by hand (not derived) so the API key is NEVER
/// rendered — only whether one is present. `upsert_provider` consumes the key
/// into a [`Secret`] immediately, so the raw `String` never reaches a log.
#[derive(Clone, Deserialize)]
pub struct ProviderUpsertArgs {
    pub id: Option<String>,
    pub kind: ProviderKind,
    pub name: String,
    pub base_url: Option<String>,
    pub default_model: String,
    pub flags: Option<CompatFlags>,
    pub api_key: Option<String>,
}

impl std::fmt::Debug for ProviderUpsertArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderUpsertArgs")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("default_model", &self.default_model)
            .field("flags", &self.flags)
            // Redacted: never print the key, only whether one was supplied.
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Public provider view returned to the frontend. Carries the non-secret
/// config plus whether a key is currently loaded in memory.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderInfo {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub base_url: Option<String>,
    pub default_model: String,
    pub flags: CompatFlags,
    pub has_key: bool,
}

/// A snapshot of a session's running token/cost accounting, read straight
/// from its [`TokenBudget`].
#[derive(Debug, Clone, Serialize)]
pub struct CostSnapshot {
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub total_cost_usd: f64,
    pub max_cost_usd: Option<f64>,
}

/// Caps editor payload for [`agent_session_update_caps`].
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateCapsArgs {
    pub max_output: Option<u32>,
    pub max_cost_usd: Option<f64>,
    pub airgap: Option<bool>,
}

/// One tool advertised to the model (settings / debug view).
#[derive(Debug, Clone, Serialize)]
pub struct ToolInfoDto {
    pub name: String,
    pub description: String,
    pub tier: String,
}

// --- commands --------------------------------------------------------------

#[tauri::command]
pub fn agent_set_key(mgr: State<'_, Arc<AgentManager>>, key: String) -> Result<(), String> {
    if key.trim().is_empty() {
        return Err("empty key".into());
    }
    // Consume the raw key into a redacting, zeroized-on-drop `Secret`
    // immediately, so it never lingers in a plain `String` that could be
    // logged.
    let secret = Secret::new(key);
    // Back-compat: the single-key chat panel sets the Anthropic key. Route it
    // to the first anthropic provider (bootstrapped at startup).
    let pid = mgr
        .list_provider_rows()
        .into_iter()
        .find(|p| p.kind == "anthropic")
        .map(|p| p.id)
        .unwrap_or_else(|| {
            let _ = mgr.store.upsert_provider(
                DEFAULT_ANTHROPIC_ID,
                "anthropic",
                "Anthropic",
                None,
                DEFAULT_MODEL,
                "{}",
            );
            DEFAULT_ANTHROPIC_ID.to_string()
        });
    mgr.set_key(pid, secret);
    Ok(())
}

#[tauri::command]
pub fn agent_has_key(mgr: State<'_, Arc<AgentManager>>) -> bool {
    mgr.has_key()
}

#[tauri::command]
pub fn provider_upsert(
    mgr: State<'_, Arc<AgentManager>>,
    cfg: ProviderUpsertArgs,
) -> Result<String, String> {
    mgr.upsert_provider(cfg)
}

#[tauri::command]
pub fn provider_list(mgr: State<'_, Arc<AgentManager>>) -> Vec<ProviderInfo> {
    mgr.provider_infos()
}

#[tauri::command]
pub fn provider_remove(mgr: State<'_, Arc<AgentManager>>, id: String) -> Result<(), String> {
    mgr.remove_provider(&id)
}

#[tauri::command]
pub async fn provider_test(
    mgr: State<'_, Arc<AgentManager>>,
    provider_id: Option<String>,
    model: Option<String>,
) -> Result<(), String> {
    // `provider_id` is optional so the back-compat "validate my key" flow can
    // call it bare; it then targets the default (first ready / anthropic)
    // provider.
    let provider_id = provider_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| mgr.default_provider_id())
        .ok_or("no provider configured")?;
    // Resolve default model from config if none supplied.
    let model = match model {
        Some(m) if !m.trim().is_empty() => m,
        _ => mgr
            .list_provider_rows()
            .into_iter()
            .find(|p| p.id == provider_id)
            .map(|p| p.default_model)
            .unwrap_or_else(|| DEFAULT_MODEL.to_string()),
    };
    // Operator-initiated connectivity probe (no session context): honour the
    // SSRF guard but not airgap, since airgap is a per-session turn policy.
    let provider = mgr.build_provider_for(&provider_id, false)?;
    provider.smoke(&model).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn provider_list_models(
    mgr: State<'_, Arc<AgentManager>>,
    provider_id: String,
) -> Result<Vec<String>, String> {
    // Build + live-list when the provider has a key; otherwise fall back to the
    // kind's static catalogue so the picker still populates before any key is
    // entered. (Anthropic's catalogue is static anyway; OpenAI's live /models
    // call already degrades to a static list, so this only adds the keyless
    // case.)
    match mgr.build_provider_for(&provider_id, false) {
        Ok(provider) => match provider.list_models().await {
            Ok(models) if !models.is_empty() => Ok(models),
            _ => Ok(mgr.static_models_for(&provider_id)),
        },
        Err(_) => Ok(mgr.static_models_for(&provider_id)),
    }
}

/// Fetch the operator's preference text for both layered scopes: the global
/// `"user"` preferences and the given engagement's ("project") preferences.
/// Missing rows come back as `None`. A store error is treated as "no
/// preference" (prefs are advisory; a read failure must never break a turn).
fn preferences_for(artemis: &Artemis, engagement_id: &str) -> (Option<String>, Option<String>) {
    let user = artemis.agent_store.get_preference("user").ok().flatten();
    let project = artemis
        .agent_store
        .get_preference(engagement_id)
        .ok()
        .flatten();
    (user, project)
}

/// Map a tool-call result's `(ok, summary)` into the audit-chain outcome
/// label. A blocked attempt (hard-deny or approval-deny) surfaces as `ok =
/// false` with a `"denied: …"` / `"approval …"` summary and is recorded as
/// `"denied"`, distinct from a tool that ran and errored (`"error"`).
fn audit_outcome(ok: bool, summary: &str) -> &'static str {
    if ok {
        "ok"
    } else if summary.starts_with("denied") || summary.starts_with("approval") {
        "denied"
    } else {
        "error"
    }
}

#[tauri::command]
pub fn agent_session_create(
    mgr: State<'_, Arc<AgentManager>>,
    artemis: State<'_, Arc<Artemis>>,
    model: Option<String>,
    provider_id: Option<String>,
    label: Option<String>,
    engagement_id: Option<String>,
) -> Result<String, String> {
    // Resolve the provider: explicit id, else the manager's default.
    let provider_id = provider_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| mgr.default_provider_id());
    // Resolve model: explicit, else the provider's default_model, else global.
    let model = model.filter(|m| !m.trim().is_empty()).unwrap_or_else(|| {
        provider_id
            .as_ref()
            .and_then(|pid| {
                mgr.list_provider_rows()
                    .into_iter()
                    .find(|p| &p.id == pid)
                    .map(|p| p.default_model)
            })
            .unwrap_or_else(|| DEFAULT_MODEL.to_string())
    });
    // The legacy `provider` column stores the provider KIND string.
    let provider_kind = provider_id
        .as_ref()
        .and_then(|pid| {
            mgr.list_provider_rows()
                .into_iter()
                .find(|p| &p.id == pid)
                .map(|p| p.kind)
        })
        .unwrap_or_else(|| "anthropic".to_string());

    // Resolve the governing engagement FIRST — an explicit id (that exists) is
    // honoured, else the seeded `ad-hoc` default — so the initial system prompt
    // can layer in this project's preference memory.
    let engagement = artemis
        .agent_store
        .current_or_default_engagement(engagement_id.as_deref())
        .map_err(|e| e.to_string())?;

    let scope_summary = {
        let rules = artemis.scope_rules.lock();
        format!("{} scope rule(s) configured", rules.len())
    };
    // The initial prompt includes the global + project preference blocks so a
    // brand-new chat is already preference-aware on its first turn.
    let (user_prefs, project_prefs) = preferences_for(&artemis, &engagement.id);
    let system = artemis_agent::context::build_system_prompt(
        &scope_summary,
        user_prefs.as_deref(),
        project_prefs.as_deref(),
    );
    let session = AgentSession::new(&model, &provider_kind, system.clone());
    let id = session.id;

    artemis
        .agent_store
        .create_session(&id.to_string(), &model, &provider_kind, &system)
        .map_err(|e| e.to_string())?;
    if let Some(pid) = &provider_id {
        let _ = artemis
            .agent_store
            .set_session_provider(&id.to_string(), Some(pid));
    }
    if let Some(l) = label.filter(|s| !s.trim().is_empty()) {
        let _ = artemis
            .agent_store
            .set_session_label(&id.to_string(), Some(&l));
    }
    // Bind the session to the engagement resolved above.
    let _ = artemis
        .agent_store
        .set_session_engagement(&id.to_string(), Some(&engagement.id));

    mgr.budgets.insert(id, session.budget.clone());
    mgr.sessions.insert(id, Arc::new(AsyncMutex::new(session)));
    Ok(id.to_string())
}

/// List chat sessions, newest-first. When `engagement_id` is `Some`, only
/// sessions governed by that engagement ("project") are returned — and when it
/// is the seeded `ad-hoc` default, legacy sessions with a NULL engagement are
/// folded in too (they resolve to ad-hoc at runtime). When `None`, every
/// session is returned, preserving the original no-arg behaviour.
#[tauri::command]
pub fn agent_list_sessions(
    artemis: State<'_, Arc<Artemis>>,
    engagement_id: Option<String>,
) -> Result<Vec<artemis_history::AgentSessionRow>, String> {
    match engagement_id.filter(|s| !s.trim().is_empty()) {
        Some(eid) => artemis
            .agent_store
            .list_sessions_for_engagement(&eid, 100)
            .map_err(|e| e.to_string()),
        None => artemis
            .agent_store
            .list_sessions(100)
            .map_err(|e| e.to_string()),
    }
}

#[tauri::command]
pub fn agent_load_messages(
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
) -> Result<Vec<artemis_history::AgentMessageRow>, String> {
    artemis
        .agent_store
        .load_messages(&session_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agent_cancel(mgr: State<'_, Arc<AgentManager>>, session_id: String) -> Result<(), String> {
    let id = Uuid::parse_str(&session_id).map_err(|e| e.to_string())?;
    if let Some(c) = mgr.cancels.get(&id) {
        c.cancel();
    }
    if let Some(s) = mgr.sessions.get(&id) {
        // Best-effort kill flag; the loop checks it each step.
        if let Ok(guard) = s.try_lock() {
            guard.kill();
        }
    }
    Ok(())
}

#[tauri::command]
pub fn agent_session_update_model(
    mgr: State<'_, Arc<AgentManager>>,
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
    model: String,
    provider_id: Option<String>,
) -> Result<(), String> {
    let id = Uuid::parse_str(&session_id).map_err(|e| e.to_string())?;
    let model = model.trim();
    if model.is_empty() {
        return Err("model id cannot be empty".into());
    }
    // Validate the target provider exists before persisting.
    if let Some(pid) = provider_id.as_deref() {
        if !mgr.list_provider_rows().iter().any(|p| p.id == pid) {
            return Err(format!("provider id {pid} not configured"));
        }
    }
    // Persist. When repointing providers, mirror the provider KIND onto the
    // legacy `provider` column too.
    let kind = provider_id.as_deref().and_then(|pid| {
        mgr.list_provider_rows()
            .into_iter()
            .find(|p| p.id == pid)
            .map(|p| p.kind)
    });
    artemis
        .agent_store
        .set_session_model(&session_id, model, kind.as_deref())
        .map_err(|e| e.to_string())?;
    if let Some(pid) = provider_id.as_deref() {
        let _ = artemis
            .agent_store
            .set_session_provider(&session_id, Some(pid));
    }
    // Update the in-memory session so the next turn picks it up.
    if let Some(s) = mgr.sessions.get(&id) {
        if let Ok(mut guard) = s.try_lock() {
            guard.model = model.to_string();
            if let Some(k) = &kind {
                guard.provider_id = k.clone();
            }
        }
    }
    Ok(())
}

#[tauri::command]
pub fn agent_session_delete(
    mgr: State<'_, Arc<AgentManager>>,
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
) -> Result<(), String> {
    let id = Uuid::parse_str(&session_id).map_err(|e| e.to_string())?;
    artemis
        .agent_store
        .delete_session(&session_id)
        .map_err(|e| e.to_string())?;
    if let Some(c) = mgr.cancels.get(&id) {
        c.cancel();
    }
    mgr.cancels.remove(&id);
    mgr.sessions.remove(&id);
    mgr.budgets.remove(&id);
    Ok(())
}

#[tauri::command]
pub fn agent_cost(
    mgr: State<'_, Arc<AgentManager>>,
    session_id: String,
) -> Result<CostSnapshot, String> {
    let id = Uuid::parse_str(&session_id).map_err(|e| e.to_string())?;
    mgr.live_session(&session_id)?;
    // Read the budget lock-free (the atomics stay consistent mid-turn).
    let budget = mgr
        .budgets
        .get(&id)
        .map(|b| b.clone())
        .ok_or("unknown session")?;
    let (input_tokens, output_tokens) = budget.totals();
    Ok(CostSnapshot {
        input_tokens,
        output_tokens,
        total_cost_usd: budget.total_cost_usd(),
        max_cost_usd: budget.max_cost_usd,
    })
}

#[tauri::command]
pub fn agent_default_system_prompt(artemis: State<'_, Arc<Artemis>>) -> Result<String, String> {
    let scope_summary = {
        let rules = artemis.scope_rules.lock();
        format!("{} scope rule(s) configured", rules.len())
    };
    // The bare default view (no session, so no engagement); preference blocks
    // are layered per session/turn in `agent_send_turn`, not here.
    Ok(artemis_agent::context::build_system_prompt(
        &scope_summary,
        None,
        None,
    ))
}

/// The prompt saved for this chat, or `None` when it uses the built-in one.
#[tauri::command]
pub fn agent_session_get_system_prompt(
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
) -> Result<Option<String>, String> {
    artemis
        .agent_store
        .get_session_system_prompt(&session_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agent_session_set_system_prompt(
    mgr: State<'_, Arc<AgentManager>>,
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
    prompt: Option<String>,
) -> Result<(), String> {
    let id = Uuid::parse_str(&session_id).map_err(|e| e.to_string())?;
    let trimmed = prompt.as_ref().map(|p| p.trim().to_string());
    let effective = match &trimmed {
        Some(p) if !p.is_empty() => Some(p.as_str()),
        _ => None,
    };
    artemis
        .agent_store
        .set_session_system_prompt(&session_id, effective)
        .map_err(|e| e.to_string())?;

    // Mirror onto the in-memory session: an override is applied verbatim; a
    // reset rebuilds the default.
    let new_prompt = match effective {
        Some(p) => p.to_string(),
        None => {
            let rules = artemis.scope_rules.lock();
            artemis_agent::context::build_system_prompt(
                &format!("{} scope rule(s) configured", rules.len()),
                None,
                None,
            )
        }
    };
    if let Some(s) = mgr.sessions.get(&id) {
        if let Ok(mut guard) = s.try_lock() {
            guard.system_prompt = new_prompt;
        }
    }
    Ok(())
}

#[tauri::command]
pub fn agent_session_update_caps(
    mgr: State<'_, Arc<AgentManager>>,
    session_id: String,
    caps: UpdateCapsArgs,
) -> Result<(), String> {
    let id = Uuid::parse_str(&session_id).map_err(|e| e.to_string())?;
    // Airgap is PER SESSION: record this session's manual toggle only. It is
    // never applied to a shared global guard (which would race other sessions)
    // — the next turn reads `engagement_floor || this` when it builds its own
    // provider's egress guard. The engagement airgap remains the authoritative
    // floor, so persisting `false` here can never lower a mandated airgap.
    if let Some(on) = caps.airgap {
        mgr.set_session_airgap(id, on)?;
    }
    if caps.max_output.is_some() || caps.max_cost_usd.is_some() {
        let session = mgr.live_session(&session_id)?;
        // Swap in a new budget carrying the requested caps, preserving the
        // running counters. `try_lock` keeps this sync command from blocking
        // the tokio runtime on an in-flight turn.
        let mut guard = session.try_lock().map_err(|_| "session busy".to_string())?;
        mgr.store
            .set_session_caps(&session_id, caps.max_output, caps.max_cost_usd)
            .map_err(|e| e.to_string())?;
        let old = guard.budget.clone();
        let (ti, to) = old.totals();
        let oc = old.total_cost_usd();
        let max_output = caps.max_output.unwrap_or(old.max_output);
        let max_cost = match caps.max_cost_usd {
            Some(c) => Some(c),
            None => old.max_cost_usd,
        };
        let nb = TokenBudget::with_caps(max_output, max_cost);
        nb.input.fetch_add(ti, Ordering::Relaxed);
        nb.output.fetch_add(to, Ordering::Relaxed);
        if oc > 0.0 {
            nb.record(&UsageReport {
                estimated_cost_usd: oc,
                ..Default::default()
            });
        }
        let nb = Arc::new(nb);
        guard.budget = nb.clone();
        mgr.budgets.insert(id, nb);
    }
    Ok(())
}

/// Every tool with the tier Arti's calls to it run at.
#[tauri::command]
pub fn agent_tools_list(registry: State<'_, Arc<ToolRegistry<AppDeps>>>) -> Vec<ToolInfoDto> {
    let capability = CapabilitySet::default();
    registry
        .list()
        .into_iter()
        .map(|info| ToolInfoDto {
            name: info.name.to_string(),
            description: info.description.to_string(),
            tier: format!("{:?}", capability.tier_of(info.name, Some(info.tier))).to_lowercase(),
        })
        .collect()
}

/// Run one turn. Streams `AgentEvent`s to `on_event`. Persists new messages
/// + usage + audit actions as the turn progresses.
// The argument count is Tauri State injection, not real parameters.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn agent_send_turn(
    mgr: State<'_, Arc<AgentManager>>,
    artemis: State<'_, Arc<Artemis>>,
    registry: State<'_, Arc<ToolRegistry<AppDeps>>>,
    deps: State<'_, Arc<AppDeps>>,
    gateway: State<'_, Arc<GuiApprovalGateway>>,
    session_id: String,
    text: String,
    on_event: Channel<AgentEvent>,
) -> Result<(), String> {
    let id = Uuid::parse_str(&session_id).map_err(|e| e.to_string())?;
    let session = mgr.live_session(&session_id)?;

    // Resolve the session's provider id (persisted on the session row) and
    // build the provider from its stored config + in-memory key.
    let session_row = artemis
        .agent_store
        .get_session(&session_id)
        .map_err(|e| e.to_string())?;
    let provider_id = session_row
        .as_ref()
        .and_then(|r| r.provider_id.clone())
        .or_else(|| mgr.default_provider_id())
        .ok_or("no provider configured")?;

    // The session's engagement is the authoritative airgap source: the
    // EFFECTIVE airgap for THIS turn is the engagement floor OR the session's
    // own manual toggle, handed to this turn's provider (which gets its own
    // egress guard). No shared global airgap is mutated, so concurrent sessions
    // cannot flip each other's floor.
    let engagement = artemis
        .agent_store
        .current_or_default_engagement(
            session_row
                .as_ref()
                .and_then(|r| r.engagement_id.as_deref()),
        )
        .map_err(|e| e.to_string())?;
    let airgap = mgr.effective_airgap(&session_id);

    let provider = mgr.build_provider_for(&provider_id, airgap)?;

    // The persisted provider KIND drives per-model pricing for the stored
    // usage row below.
    let provider_kind = session_row
        .as_ref()
        .map(|r| r.provider.clone())
        .unwrap_or_else(|| "anthropic".to_string());

    // Recompute the EFFECTIVE system prompt for this turn and set it on the
    // in-memory session, so edits to the override or to preferences take
    // effect on the next turn. Composition (see `context::apply_preferences`):
    //
    //   base  = session's system-prompt override (if set & non-empty)
    //           ELSE the freshly-built default (scope summary)
    //   + global ("user") operator preferences
    //   + this project's (engagement) preferences
    //
    // Preference blocks are operator-authored (trusted) and layered on top of
    // the base, after the scope summary.
    let model = {
        let base = match session_row
            .as_ref()
            .and_then(|r| r.system_prompt_override.clone())
            .filter(|ov| !ov.trim().is_empty())
        {
            Some(ov) => ov,
            None => {
                let scope_summary = {
                    let rules = artemis.scope_rules.lock();
                    format!("{} scope rule(s) configured", rules.len())
                };
                artemis_agent::context::build_system_prompt(&scope_summary, None, None)
            }
        };
        let (user_prefs, project_prefs) = preferences_for(&artemis, &engagement.id);
        let effective = artemis_agent::context::apply_preferences(
            base,
            user_prefs.as_deref(),
            project_prefs.as_deref(),
        );
        let mut guard = session.lock().await;
        guard.system_prompt = effective;
        guard.model.clone()
    };

    // How many messages are already persisted (= current len; the loop only
    // appends). We persist everything added beyond this after the turn.
    let persisted_before = session.lock().await.messages.len();

    let cancel = CancellationToken::new();
    mgr.cancels.insert(id, cancel.clone());

    let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
    let runner = AgentRunner {
        session: session.clone(),
        provider,
        registry: registry.inner().clone(),
        deps: deps.inner().clone(),
        gateway: gateway.inner().clone(),
        capability: Arc::new(CapabilitySet::default()),
        events: tx,
        cancel: cancel.clone(),
        tool_schemas: AgentRunner::tool_schemas_from(&registry),
        // Per-chat working memory: the session id becomes the bus `client`,
        // so `notes.remember` / `notes.recall` bucket per chat-session.
        session_id: session_id.clone(),
    };

    // Forward events to the UI + persist actions as they arrive.
    let store = artemis.agent_store.clone();
    let sid = session_id.clone();
    let forward = tokio::spawn(async move {
        // id -> (tool name, args digest) captured from Start/NeedsApproval.
        let mut pending: HashMap<String, (String, String)> = HashMap::new();
        let mut usage_in = 0u32;
        let mut usage_out = 0u32;
        while let Some(ev) = rx.recv().await {
            match &ev {
                AgentEvent::ToolCallNeedsApproval { id, name } => {
                    pending
                        .entry(id.clone())
                        .or_insert((name.clone(), String::new()));
                }
                AgentEvent::ToolCallStart { id, name, args, .. } => {
                    let digest =
                        format!("b3:{}", blake3::hash(args.to_string().as_bytes()).to_hex());
                    pending.insert(id.clone(), (name.clone(), digest));
                }
                AgentEvent::ToolCallResult {
                    id, ok, summary, ..
                } => {
                    if let Some((name, digest)) = pending.remove(id) {
                        // Every attempted call now emits a ToolCallStart before
                        // the capability check, so `pending` holds an entry even
                        // for a hard-denied or approval-denied attempt — each
                        // produces an audit row. Classify blocked attempts as
                        // "denied" so the chain distinguishes a refused call
                        // from a tool that ran and errored.
                        let outcome = audit_outcome(*ok, summary);
                        // Don't silently drop a failed audit append — a missing
                        // row is a gap in a tamper-evident record, worth a log.
                        if let Err(e) = store.append_action(&sid, &name, &digest, outcome) {
                            tracing::warn!(
                                error = %e,
                                session = %sid,
                                tool = %name,
                                "failed to append tool-action audit row"
                            );
                        }
                    }
                }
                AgentEvent::Usage {
                    input_tokens,
                    output_tokens,
                } => {
                    usage_in += input_tokens;
                    usage_out += output_tokens;
                }
                _ => {}
            }
            // Relay to the frontend; a closed channel just ends forwarding.
            if on_event.send(ev).is_err() {
                break;
            }
        }
        (usage_in, usage_out)
    });

    let run_result = runner.run_turn(text).await;
    mgr.cancels.remove(&id);

    // Drop the runner so its event sender closes — otherwise the forwarder
    // task below blocks forever on `rx.recv()` and this command never
    // returns, leaving the UI stuck in the "streaming" state.
    drop(runner);

    // Drain the forwarder and get usage totals.
    let (usage_in, usage_out) = forward.await.unwrap_or((0, 0));

    // Persist new messages + usage.
    {
        let guard = session.lock().await;
        for (i, msg) in guard.messages.iter().enumerate().skip(persisted_before) {
            let role = match msg.role {
                artemis_agent::provider::Role::User => "user",
                artemis_agent::provider::Role::Assistant => "assistant",
                artemis_agent::provider::Role::Tool => "tool",
            };
            let content = serde_json::to_string(&msg.content).unwrap_or_default();
            let _ = artemis
                .agent_store
                .append_message(&session_id, role, &content);
            let _ = i;
        }
        // Derive a title from the first user message if not set.
        if persisted_before == 0 {
            if let Some(first) = guard.messages.first() {
                if let Some(artemis_agent::provider::ContentBlock::Text { text: t }) =
                    first.content.first()
                {
                    let title: String = t.chars().take(60).collect();
                    let _ = artemis.agent_store.set_title(&session_id, &title);
                }
            }
        }
    }
    // Per-model cost from the pricing table, using the session's provider kind
    // + model. Replaces the old hardcoded Opus 15/75 arithmetic.
    let usage = UsageReport {
        input_tokens: usage_in,
        output_tokens: usage_out,
        ..Default::default()
    };
    let cost = pricing::cost_usd(&provider_kind, &model, &usage);
    let _ = artemis
        .agent_store
        .add_usage(&session_id, usage_in, usage_out, cost);

    run_result
}

// --- agent working memory --------------------------------------------------
//
// IPC-level accessors over `AgentStore`'s `memory_add` / `memory_query` (the
// `agent_memory` kind/content surface behind the `notes.remember` /
// `notes.recall` bus tools), for the GUI to read/write working memory directly.

/// Store one working-memory row for a session. `kind` is one of
/// `fact` | `hypothesis` | `plan` | `note`. Returns the new row's id.
#[tauri::command]
pub fn agent_memory_add(
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
    kind: String,
    content: String,
) -> Result<String, String> {
    artemis
        .agent_store
        .memory_add(&session_id, &kind, &content)
        .map_err(|e| e.to_string())
}

/// Query a session's working-memory rows, newest-first, optionally filtered to
/// a single `kind`. `limit` defaults to 50.
#[tauri::command]
pub fn agent_memory_query(
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
    kind: Option<String>,
    limit: Option<u32>,
) -> Result<Vec<artemis_history::MemoryRow>, String> {
    artemis
        .agent_store
        .memory_query(&session_id, kind.as_deref(), limit.unwrap_or(50))
        .map_err(|e| e.to_string())
}

// --- audit chain exposure --------------------------------------------------
//
// Read-only views over the hash-chained `agent_actions` audit; the chain is
// built by `AgentStore::append_action` in `agent_send_turn`'s forwarder.

/// List a session's tool-action audit rows in chain order (`seq` ascending).
#[tauri::command]
pub fn agent_audit_list(
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
) -> Result<Vec<artemis_history::AuditActionRow>, String> {
    artemis
        .agent_store
        .list_actions(&session_id)
        .map_err(|e| e.to_string())
}

/// Verify a session's audit chain, reporting the first broken link's `seq`.
#[tauri::command]
pub fn agent_audit_verify(
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
) -> Result<artemis_history::AuditVerify, String> {
    artemis
        .agent_store
        .verify_chain_detailed(&session_id)
        .map_err(|e| e.to_string())
}

// --- engagement envelope ---------------------------------------------------
//
// An engagement is the authorization envelope a session is bound to. Sessions
// without one resolve to the seeded `ad-hoc` default.

/// Create an engagement from a name + authorization document text. Returns the
/// new engagement's id. The store computes the blake3 `auth_doc_hash` and
/// stamps `confirmed_at`.
#[tauri::command]
pub fn engagement_create(
    artemis: State<'_, Arc<Artemis>>,
    name: String,
    auth_doc_text: String,
) -> Result<String, String> {
    if name.trim().is_empty() {
        return Err("engagement name cannot be empty".into());
    }
    artemis
        .agent_store
        .create_engagement(name.trim(), &auth_doc_text)
        .map_err(|e| e.to_string())
}

/// List all engagements (newest-first; the seeded `ad-hoc` default is always
/// present).
#[tauri::command]
pub fn engagement_list(
    artemis: State<'_, Arc<Artemis>>,
) -> Result<Vec<artemis_history::Engagement>, String> {
    artemis
        .agent_store
        .list_engagements()
        .map_err(|e| e.to_string())
}

/// Fetch one engagement by id.
#[tauri::command]
pub fn engagement_get(
    artemis: State<'_, Arc<Artemis>>,
    id: String,
) -> Result<artemis_history::Engagement, String> {
    artemis
        .agent_store
        .get_engagement(&id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("engagement {id} not found"))
}

/// Bind an existing session to an engagement (or the `ad-hoc` default when
/// `engagement_id` is omitted / unknown). Lets the UI re-govern the active
/// session; the new airgap floor takes effect on its next turn.
#[tauri::command]
pub fn agent_session_set_engagement(
    artemis: State<'_, Arc<Artemis>>,
    session_id: String,
    engagement_id: Option<String>,
) -> Result<(), String> {
    let engagement = artemis
        .agent_store
        .current_or_default_engagement(engagement_id.as_deref())
        .map_err(|e| e.to_string())?;
    artemis
        .agent_store
        .set_session_engagement(&session_id, Some(&engagement.id))
        .map_err(|e| e.to_string())
}

/// Toggle an engagement's airgap flag. Authoritative: when on, every session
/// bound to this engagement runs with the egress guard airgapped (enforced per
/// turn in `agent_send_turn`).
#[tauri::command]
pub fn engagement_set_airgap(
    artemis: State<'_, Arc<Artemis>>,
    id: String,
    on: bool,
) -> Result<(), String> {
    artemis
        .agent_store
        .set_engagement_airgap(&id, on)
        .map_err(|e| e.to_string())
}

// --- Feature 3: operator preference memory ---------------------------------
//
// User-authored preference text layered into the agent's system prompt each
// turn (like a global + per-project CLAUDE.md). `scope` is the convention:
//   * `"user"`          — global preferences, applied to every chat.
//   * an engagement id  — that project's preferences.
// The layering happens in `agent_send_turn` (and at `agent_session_create`);
// these commands only read/write the stored text.

/// Read the preference text for a scope. `scope` is `"user"` (global) or an
/// engagement id (project). Returns `null` when nothing is stored.
#[tauri::command]
pub fn preferences_get(
    artemis: State<'_, Arc<Artemis>>,
    scope: String,
) -> Result<Option<String>, String> {
    artemis
        .agent_store
        .get_preference(&scope)
        .map_err(|e| e.to_string())
}

/// Upsert the preference text for a scope (`"user"` = global, else an
/// engagement id). Empty / whitespace-only `content` CLEARS the scope's
/// preferences (the row is deleted), so no empty block is ever injected.
#[tauri::command]
pub fn preferences_set(
    artemis: State<'_, Arc<Artemis>>,
    scope: String,
    content: String,
) -> Result<(), String> {
    if scope.trim().is_empty() {
        return Err("preference scope cannot be empty".into());
    }
    artemis
        .agent_store
        .set_preference(&scope, &content)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use artemis_agent::provider::ContentBlock;
    use artemis_history::IngestActor;
    use tempfile::TempDir;

    fn store() -> (AgentStore, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("project.sqlite");
        let (_actor, _ingest, pool) = IngestActor::open(db, dir.path().join("blobs")).unwrap();
        (AgentStore::new(pool), dir)
    }

    /// Mirrors the effective-prompt composition `agent_send_turn` performs:
    /// base (override ELSE default) + user prefs + project prefs. No Tauri
    /// harness needed — it exercises the same store reads + `apply_preferences`
    /// the command uses.
    #[test]
    fn effective_prompt_layers_override_user_and_project() {
        let (st, _dir) = store();
        let engagement_id = st.create_engagement("Proj", "auth").unwrap();
        st.set_preference("user", "GLOBAL-PREF").unwrap();
        st.set_preference(&engagement_id, "PROJECT-PREF").unwrap();

        // Compose exactly as the command does, with a session override as base.
        let base = "OVERRIDE-BASE".to_string();
        let user = st.get_preference("user").unwrap();
        let project = st.get_preference(&engagement_id).unwrap();
        let effective =
            artemis_agent::context::apply_preferences(base, user.as_deref(), project.as_deref());

        let base_at = effective.find("OVERRIDE-BASE").unwrap();
        let user_at = effective.find("GLOBAL-PREF").unwrap();
        let proj_at = effective.find("PROJECT-PREF").unwrap();
        assert!(
            base_at < user_at && user_at < proj_at,
            "override, then user, then project"
        );
        assert!(effective.contains("## Operator preferences (apply to every task)"));
        assert!(effective.contains("## Project context"));

        // Default base (no override) with no prefs set is the bare prompt.
        let bare =
            artemis_agent::context::build_system_prompt("0 scope rule(s) configured", None, None);
        assert!(!bare.contains("## Operator preferences"));
    }

    #[test]
    fn audit_outcome_classifies_ok_error_and_denied() {
        assert_eq!(audit_outcome(true, "{result}"), "ok");
        assert_eq!(audit_outcome(false, "connection refused"), "error");
        assert_eq!(
            audit_outcome(false, "denied: High tools are disabled"),
            "denied"
        );
        assert_eq!(audit_outcome(false, "denied: operator denied"), "denied");
        assert_eq!(audit_outcome(false, "approval pending; not run"), "denied");
    }

    /// A denied tool call must still land in the audit chain. This mirrors the
    /// `agent_send_turn` forwarder's capture→audit path: a ToolCallStart gives
    /// the forwarder the tool name + args digest (emitted for EVERY attempt,
    /// before the capability check), and a denied ToolCallResult then writes a
    /// `"denied"` audit row — rather than the attempt being invisible.
    #[test]
    fn denied_tool_call_produces_audit_row() {
        use std::collections::HashMap;

        let (st, _dir) = store();
        let sid = uuid::Uuid::now_v7().to_string();
        st.create_session(&sid, "m", "anthropic", "sys").unwrap();

        // The events a hard-denied Critical call produces, in order.
        let events = vec![
            AgentEvent::ToolCallStart {
                id: "call_1".into(),
                name: "intruder.launch".into(),
                args: serde_json::json!({"host": "x"}),
                tier: "critical".into(),
            },
            AgentEvent::ToolCallResult {
                id: "call_1".into(),
                ok: false,
                summary: "denied: Critical tools are disabled this session".into(),
                structured: None,
            },
        ];

        // Drive the same capture→audit logic the forwarder uses.
        let mut pending: HashMap<String, (String, String)> = HashMap::new();
        for ev in &events {
            match ev {
                AgentEvent::ToolCallStart { id, name, args, .. } => {
                    let digest =
                        format!("b3:{}", blake3::hash(args.to_string().as_bytes()).to_hex());
                    pending.insert(id.clone(), (name.clone(), digest));
                }
                AgentEvent::ToolCallResult {
                    id, ok, summary, ..
                } => {
                    if let Some((name, digest)) = pending.remove(id) {
                        let outcome = audit_outcome(*ok, summary);
                        st.append_action(&sid, &name, &digest, outcome).unwrap();
                    }
                }
                _ => {}
            }
        }

        let rows = st.list_actions(&sid).unwrap();
        assert_eq!(
            rows.len(),
            1,
            "a denied attempt must produce exactly one row"
        );
        assert_eq!(rows[0].tool, "intruder.launch");
        assert_eq!(rows[0].outcome, "denied");
        assert!(
            st.verify_chain(&sid).unwrap(),
            "the audit chain stays intact"
        );
    }

    #[test]
    fn env_seeding_bootstraps_anthropic_and_loads_key() {
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, Some("sk-ant-xyz".into()), None);
        let infos = mgr.provider_infos();
        // A default anthropic provider is bootstrapped and holds the key.
        let anth = infos.iter().find(|p| p.kind == "anthropic").unwrap();
        assert!(anth.has_key, "anthropic key should be loaded from env");
        assert!(mgr.has_key());
        // OpenAI is bootstrapped too now, but holds no key (no OPENAI_API_KEY).
        let oai = infos.iter().find(|p| p.kind == "openai").unwrap();
        assert!(!oai.has_key, "openai seeded keyless without env key");
    }

    #[test]
    fn env_seeding_without_keys_still_bootstraps_default() {
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, None, None);
        let infos = mgr.provider_infos();
        // Anthropic, OpenAI, and the three OpenAI-compatible presets
        // (OpenRouter, Ollama, LM Studio) are all offered out of the box,
        // keyless.
        assert_eq!(infos.len(), 5);
        assert!(infos.iter().any(|p| p.id == DEFAULT_ANTHROPIC_ID));
        assert!(infos.iter().any(|p| p.id == DEFAULT_OPENAI_ID));
        assert!(infos.iter().any(|p| p.id == DEFAULT_OPENROUTER_ID));
        assert!(infos.iter().any(|p| p.id == DEFAULT_OLLAMA_ID));
        assert!(infos.iter().any(|p| p.id == DEFAULT_LMSTUDIO_ID));
        // Local presets carry their base URL so they work out of the box.
        let ollama = infos.iter().find(|p| p.id == DEFAULT_OLLAMA_ID).unwrap();
        assert_eq!(
            ollama.base_url.as_deref(),
            Some("http://localhost:11434/v1")
        );
        assert!(
            infos.iter().all(|p| !p.has_key),
            "no env key means no key in memory"
        );
        assert!(!mgr.has_key());
        // Default provider resolves to the bootstrap anthropic config.
        assert_eq!(
            mgr.default_provider_id().as_deref(),
            Some(DEFAULT_ANTHROPIC_ID)
        );
    }

    #[test]
    fn env_seeding_loads_openai_key_and_creates_config() {
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, None, Some("sk-openai".into()));
        let infos = mgr.provider_infos();
        let oai = infos.iter().find(|p| p.kind == "openai").unwrap();
        assert!(oai.has_key);
        // With a ready OpenAI key, the default provider prefers the keyed one.
        assert_eq!(
            mgr.default_provider_id().as_deref(),
            Some(DEFAULT_OPENAI_ID)
        );
    }

    #[test]
    fn static_models_populate_without_a_key() {
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, None, None);
        // Both bootstrap providers expose a model catalogue even with no key,
        // so the picker populates before any credential is entered.
        assert!(
            mgr.static_models_for(DEFAULT_ANTHROPIC_ID)
                .iter()
                .any(|m| m == "claude-opus-4-8"),
            "anthropic catalogue should list its models keyless"
        );
        assert!(
            mgr.static_models_for(DEFAULT_OPENAI_ID)
                .iter()
                .any(|m| m.starts_with("gpt-4o")),
            "openai catalogue should list its models keyless"
        );
    }

    #[test]
    fn provider_upsert_persists_config_and_memory_key_only() {
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, None, None);
        let id = mgr
            .upsert_provider(ProviderUpsertArgs {
                id: Some("p1".into()),
                kind: ProviderKind::OpenaiCompat,
                name: "Local LM".into(),
                base_url: Some("http://localhost:1234/v1".into()),
                default_model: "llama-3".into(),
                flags: Some(CompatFlags::default()),
                api_key: Some("sk-local".into()),
            })
            .unwrap();
        assert_eq!(id, "p1");
        let info = mgr
            .provider_infos()
            .into_iter()
            .find(|p| p.id == "p1")
            .unwrap();
        assert_eq!(info.kind, "openai_compat");
        assert!(info.has_key, "key present in memory");
        assert_eq!(info.base_url.as_deref(), Some("http://localhost:1234/v1"));

        // The persisted row must NOT contain the key anywhere.
        let rows = mgr.store.list_providers().unwrap();
        let row = rows.iter().find(|r| r.id == "p1").unwrap();
        let serialized = serde_json::to_string(row).unwrap();
        assert!(
            !serialized.contains("sk-local"),
            "key leaked into persisted provider row: {serialized}"
        );
    }

    #[test]
    fn provider_remove_drops_config_and_key() {
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, None, None);
        mgr.upsert_provider(ProviderUpsertArgs {
            id: Some("p2".into()),
            kind: ProviderKind::Openai,
            name: "OAI".into(),
            base_url: None,
            default_model: "gpt-4o".into(),
            flags: None,
            api_key: Some("sk-x".into()),
        })
        .unwrap();
        assert!(mgr.provider_infos().iter().any(|p| p.id == "p2"));
        mgr.remove_provider("p2").unwrap();
        assert!(!mgr.provider_infos().iter().any(|p| p.id == "p2"));
        assert!(mgr.key("p2").is_none(), "key dropped on remove");
    }

    #[test]
    fn engagement_airgap_is_authoritative_floor() {
        // `effective_airgap` is what each turn reads: engagement floor OR the
        // session's manual toggle. The floor can never be lowered by a manual
        // "off".
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, None, None);

        // A session on the ad-hoc default has no airgap floor.
        let sid = Uuid::now_v7();
        let sids = sid.to_string();
        mgr.store
            .create_session(&sids, "m", "anthropic", "sys")
            .unwrap();
        mgr.store
            .set_session_engagement(&sids, Some(artemis_history::DEFAULT_ENGAGEMENT_ID))
            .unwrap();
        assert!(!mgr.effective_airgap(&sids), "ad-hoc default has no floor");

        // Manual toggle off with no floor -> effective off.
        mgr.set_session_airgap(sid, false).unwrap();
        assert!(!mgr.effective_airgap(&sids));

        // Manual toggle on -> effective on.
        mgr.set_session_airgap(sid, true).unwrap();
        assert!(mgr.effective_airgap(&sids));

        // Bind to an airgapped engagement: the floor forces airgap on even when
        // the manual toggle asks to turn it off.
        let eid = mgr.store.create_engagement("Scoped", "auth").unwrap();
        mgr.store.set_engagement_airgap(&eid, true).unwrap();
        mgr.store.set_session_engagement(&sids, Some(&eid)).unwrap();
        mgr.set_session_airgap(sid, false).unwrap();
        assert!(
            mgr.effective_airgap(&sids),
            "engagement floor keeps airgap on despite manual off"
        );
    }

    #[tokio::test]
    async fn chats_resume_after_a_restart() {
        let (st, _dir) = store();
        let sid = Uuid::now_v7();
        let sids = sid.to_string();
        st.create_session(&sids, "m", "openai_compat", "sys")
            .unwrap();
        for msg in [
            Message::user_text("hello"),
            Message::assistant(vec![ContentBlock::Text { text: "hi".into() }]),
        ] {
            let role = if msg.role == Role::User {
                "user"
            } else {
                "assistant"
            };
            let content = serde_json::to_string(&msg.content).unwrap();
            st.append_message(&sids, role, &content).unwrap();
        }
        st.add_usage(&sids, 100, 20, 0.5).unwrap();
        st.set_session_caps(&sids, Some(1000), Some(2.0)).unwrap();
        st.set_session_airgap(&sids, true).unwrap();

        // A new manager has nothing in memory, as after a relaunch.
        let mgr = AgentManager::new_with_env(st, None, None);
        let live = mgr.live_session(&sids).unwrap();
        let s = live.lock().await;
        assert_eq!((s.id, s.model.as_str()), (sid, "m"));
        assert_eq!(s.messages.len(), 2);
        assert_eq!(s.messages[1].role, Role::Assistant);
        assert_eq!(s.budget.totals(), (100, 20));
        assert_eq!(
            (s.budget.max_output, s.budget.max_cost_usd),
            (1000, Some(2.0))
        );
        assert!((s.budget.total_cost_usd() - 0.5).abs() < 1e-9);
        assert!(mgr.effective_airgap(&sids));
        assert!(Arc::ptr_eq(&live, &mgr.live_session(&sids).unwrap()));
        assert!(mgr.live_session(&Uuid::now_v7().to_string()).is_err());
    }

    #[test]
    fn per_session_airgap_does_not_leak_across_sessions() {
        // Regression for the per-session airgap race: one session's airgap
        // setting must not affect another's. Previously a single shared guard
        // meant session B could flip session A's floor.
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, None, None);

        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        for id in [a, b] {
            let s = id.to_string();
            mgr.store
                .create_session(&s, "m", "anthropic", "sys")
                .unwrap();
            mgr.store
                .set_session_engagement(&s, Some(artemis_history::DEFAULT_ENGAGEMENT_ID))
                .unwrap();
        }

        // Session A airgapped, session B not.
        mgr.set_session_airgap(a, true).unwrap();
        mgr.set_session_airgap(b, false).unwrap();

        assert!(
            mgr.effective_airgap(&a.to_string()),
            "A should be airgapped"
        );
        assert!(
            !mgr.effective_airgap(&b.to_string()),
            "B must be unaffected by A's airgap"
        );

        // Flipping B on must still leave A as it was, and vice versa.
        mgr.set_session_airgap(b, true).unwrap();
        mgr.set_session_airgap(a, false).unwrap();
        assert!(mgr.effective_airgap(&b.to_string()));
        assert!(!mgr.effective_airgap(&a.to_string()), "A independently off");
    }

    #[test]
    fn provider_build_gets_independent_airgap_guards() {
        // Two providers built for the same config with different airgap flags
        // behave independently (fresh guard each), with no shared global.
        let (st, _dir) = store();
        let mgr = AgentManager::new_with_env(st, Some("sk-ant-xyz".into()), None);
        let pid = mgr.default_provider_id().unwrap();

        // Airgapped build -> any live call is AirgapBlocked.
        let airgapped = mgr.build_provider_for(&pid, true).unwrap();
        assert_eq!(airgapped.id(), "anthropic");

        // Non-airgapped build of the SAME provider is a distinct object with
        // its own guard (building it does not disturb the first).
        let open = mgr.build_provider_for(&pid, false).unwrap();
        assert_eq!(open.id(), "anthropic");
    }

    #[test]
    fn agent_memory_add_and_query_round_trip() {
        let (st, _dir) = store();
        let sid = "copilot";
        let id = st.memory_add(sid, "fact", "target uses JWTs").unwrap();
        assert!(!id.is_empty());
        st.memory_add(sid, "plan", "fuzz the login form").unwrap();

        let all = st.memory_query(sid, None, 50).unwrap();
        assert_eq!(all.len(), 2);

        let facts = st.memory_query(sid, Some("fact"), 50).unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].content, "target uses JWTs");
    }
}
