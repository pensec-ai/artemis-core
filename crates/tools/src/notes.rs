//! `notes.remember` / `notes.recall` — the agent's working memory.
//!
//! A per-session scratchpad of verified facts, hypotheses, plans, and freeform
//! notes, backed by `agent_memory` via [`artemis_history::AgentStore`]. Both
//! tools are Low tier: no egress, no destructive effect on a target. Memory is
//! keyed off `ctx.client`, so different client/session ids get fully isolated
//! remember/recall.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_history::MemoryRow;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

/// One working-memory row on the wire. Mirrors [`MemoryRow`] but also derives
/// `JsonSchema` so the registry can publish the output schema.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct MemoryRowIO {
    pub id: String,
    /// The session / stable per-run key this note belongs to.
    pub session_id: Option<String>,
    /// `fact` | `hypothesis` | `plan` | `note`.
    pub kind: String,
    pub content: String,
    pub created_at: String,
}

impl From<MemoryRow> for MemoryRowIO {
    fn from(r: MemoryRow) -> Self {
        MemoryRowIO {
            id: r.id,
            session_id: r.session_id,
            kind: r.kind,
            content: r.content,
            created_at: r.created_at,
        }
    }
}

/// Derive the per-run memory key from the call context (`ctx.client`, or
/// `"global"` when empty).
fn session_key(ctx: &ToolCtx<'_, AppDeps>) -> String {
    let c = ctx.client.trim();
    if c.is_empty() {
        "global".to_string()
    } else {
        c.to_string()
    }
}

// ---------------------------------------------------------------------------
// notes.remember
// ---------------------------------------------------------------------------

fn default_kind() -> String {
    "note".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct NotesRememberArgs {
    /// `fact` (a verified observation), `hypothesis` (a working theory),
    /// `plan` (a todo the agent set itself), or `note` (the default,
    /// freeform). Stored as given — any string is accepted, but these four are
    /// the intended taxonomy.
    #[serde(default = "default_kind")]
    pub kind: String,
    /// The note text to pin.
    pub content: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct NotesRememberOut {
    /// The new memory row's id.
    pub id: String,
}

pub struct NotesRemember;

#[async_trait]
impl ToolHandler<AppDeps> for NotesRemember {
    fn name(&self) -> &'static str {
        "notes.remember"
    }
    fn description(&self) -> &'static str {
        "Pin a note into the agent's working memory for later recall: a fact, \
         hypothesis, plan, or freeform note. Use it to remember observations \
         across a long engagement."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = NotesRememberArgs;
    type Output = NotesRememberOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let content = args.content.trim();
        if content.is_empty() {
            return Err(ToolError::internal("notes.remember: content is empty"));
        }
        let kind = {
            let k = args.kind.trim().to_ascii_lowercase();
            if k.is_empty() {
                default_kind()
            } else {
                k
            }
        };
        let key = session_key(ctx);
        let id = ctx
            .state
            .agent_store()
            .memory_add(&key, &kind, content)
            .map_err(|e| ToolError::internal(format!("notes.remember: {e}")))?;
        Ok(NotesRememberOut { id })
    }
}

// ---------------------------------------------------------------------------
// notes.recall
// ---------------------------------------------------------------------------

fn default_recall_limit() -> u32 {
    10
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct NotesRecallArgs {
    /// Optional free-text substring to match against note content. When
    /// omitted (or empty) all notes for the current run are returned.
    #[serde(default)]
    pub query: Option<String>,
    /// Optional `kind` filter (`fact` | `hypothesis` | `plan` | `note`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Max rows to return (default 10, capped at 500).
    #[serde(default = "default_recall_limit")]
    pub limit: u32,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct NotesRecallOut {
    /// Matching working-memory rows, newest-first.
    pub items: Vec<MemoryRowIO>,
}

pub struct NotesRecall;

#[async_trait]
impl ToolHandler<AppDeps> for NotesRecall {
    fn name(&self) -> &'static str {
        "notes.recall"
    }
    fn description(&self) -> &'static str {
        "Read the agent's working memory back, newest-first. Optionally filter \
         by a free-text query substring and/or a note kind. Call this to pick \
         up facts, hypotheses and plans pinned earlier with notes.remember."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = NotesRecallArgs;
    type Output = NotesRecallOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let key = session_key(ctx);
        let limit = args.limit.clamp(1, 500);
        let kind = args
            .kind
            .as_ref()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty());
        let store = ctx.state.agent_store();

        let query = args
            .query
            .as_ref()
            .map(|q| q.trim().to_string())
            .filter(|q| !q.is_empty());

        let rows = match query {
            Some(q) => {
                // Substring recall, then apply the optional kind filter in
                // Rust (the store's recall is content-only).
                let mut rows = store
                    .memory_recall(&key, &q, limit)
                    .map_err(|e| ToolError::internal(format!("notes.recall: {e}")))?;
                if let Some(k) = &kind {
                    rows.retain(|r| &r.kind == k);
                }
                rows
            }
            None => store
                .memory_query(&key, kind.as_deref(), limit)
                .map_err(|e| ToolError::internal(format!("notes.recall: {e}")))?,
        };

        Ok(NotesRecallOut {
            items: rows.into_iter().map(MemoryRowIO::from).collect(),
        })
    }
}
