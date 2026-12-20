//! `organizer.add` / `organizer.list` — shelve interesting exchanges and
//! findings to revisit (Burp's "Organizer").
//!
//! Thin bus wrappers over [`artemis_history::Organizer`]. Both are Low tier:
//! no egress, no destructive effect. The store's [`OrganizerItem`] only
//! derives `Serialize`, so this crate owns an IO mirror that also derives
//! `JsonSchema`.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_history::{NewOrganizerItem, OrganizerItem};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

/// One shelved item on the wire. Mirrors [`OrganizerItem`].
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct OrganizerItemIO {
    pub id: String,
    pub created_at: String,
    /// `"exchange"` or `"finding"`.
    pub kind: String,
    /// The referenced exchange id or finding id.
    pub ref_id: String,
    pub title: String,
    pub note: Option<String>,
    /// Colour / severity tag.
    pub label: Option<String>,
    /// `"todo"` | `"done"`.
    pub status: String,
}

impl From<OrganizerItem> for OrganizerItemIO {
    fn from(i: OrganizerItem) -> Self {
        OrganizerItemIO {
            id: i.id,
            created_at: i.created_at,
            kind: i.kind,
            ref_id: i.ref_id,
            title: i.title,
            note: i.note,
            label: i.label,
            status: i.status,
        }
    }
}

// ---------------------------------------------------------------------------
// organizer.add
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OrganizerAddArgs {
    /// What is being shelved: `"exchange"` or `"finding"`.
    pub kind: String,
    /// The referenced exchange id or finding id.
    pub ref_id: String,
    /// A short human-readable title for the shelf row.
    pub title: String,
    /// An optional free-text note.
    #[serde(default)]
    pub note: Option<String>,
    /// An optional colour / severity label.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct OrganizerAddOut {
    /// The new shelf item's id.
    pub id: String,
}

pub struct OrganizerAdd;

#[async_trait]
impl ToolHandler<AppDeps> for OrganizerAdd {
    fn name(&self) -> &'static str {
        "organizer.add"
    }
    fn description(&self) -> &'static str {
        "Shelve an exchange or finding in the Organizer with an optional note and label."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = OrganizerAddArgs;
    type Output = OrganizerAddOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let kind = args.kind.trim().to_ascii_lowercase();
        if kind != "exchange" && kind != "finding" {
            return Err(ToolError::internal(format!(
                "organizer.add: invalid kind {:?} (expected \"exchange\" or \"finding\")",
                args.kind
            )));
        }
        let id = ctx
            .state
            .organizer
            .add(NewOrganizerItem {
                kind,
                ref_id: args.ref_id,
                title: args.title,
                note: args.note,
                label: args.label,
            })
            .map_err(|e| ToolError::internal(format!("organizer.add: {e}")))?;
        Ok(OrganizerAddOut { id })
    }
}

// ---------------------------------------------------------------------------
// organizer.list
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OrganizerListArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct OrganizerListOut {
    /// Shelved items, newest-first.
    pub items: Vec<OrganizerItemIO>,
}

pub struct OrganizerList;

#[async_trait]
impl ToolHandler<AppDeps> for OrganizerList {
    fn name(&self) -> &'static str {
        "organizer.list"
    }
    fn description(&self) -> &'static str {
        "List shelved Organizer items, newest-first."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = OrganizerListArgs;
    type Output = OrganizerListOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let rows = ctx
            .state
            .organizer
            .list()
            .map_err(|e| ToolError::internal(format!("organizer.list: {e}")))?;
        Ok(OrganizerListOut {
            items: rows.into_iter().map(OrganizerItemIO::from).collect(),
        })
    }
}

// ---------------------------------------------------------------------------
// organizer.set_status  (mirror organizer_set_status)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OrganizerSetStatusArgs {
    pub id: String,
    /// `"todo"` or `"done"`.
    pub status: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct OrganizerMutateOut {
    /// `false` when no item with that id existed.
    pub found: bool,
}

pub struct OrganizerSetStatus;

#[async_trait]
impl ToolHandler<AppDeps> for OrganizerSetStatus {
    fn name(&self) -> &'static str {
        "organizer.set_status"
    }
    fn description(&self) -> &'static str {
        "Update a shelved Organizer item's triage status (todo/done)."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = OrganizerSetStatusArgs;
    type Output = OrganizerMutateOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let found = ctx
            .state
            .organizer
            .set_status(&args.id, &args.status)
            .map_err(|e| ToolError::internal(format!("organizer.set_status: {e}")))?;
        Ok(OrganizerMutateOut { found })
    }
}

// ---------------------------------------------------------------------------
// organizer.remove  (mirror organizer_remove)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OrganizerRemoveArgs {
    pub id: String,
}

pub struct OrganizerRemove;

#[async_trait]
impl ToolHandler<AppDeps> for OrganizerRemove {
    fn name(&self) -> &'static str {
        "organizer.remove"
    }
    fn description(&self) -> &'static str {
        "Remove a shelved item from the Organizer."
    }
    fn tier(&self) -> Tier {
        Tier::Medium
    }
    type Args = OrganizerRemoveArgs;
    type Output = OrganizerMutateOut;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let found = ctx
            .state
            .organizer
            .remove(&args.id)
            .map_err(|e| ToolError::internal(format!("organizer.remove: {e}")))?;
        Ok(OrganizerMutateOut { found })
    }
}
