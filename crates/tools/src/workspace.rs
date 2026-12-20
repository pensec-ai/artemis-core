//! `workspace.*` tools — portable `.artemis` bundle export / inspect / import.
//!
//! Mirrors the `workspace_export` / `workspace_manifest` / `workspace_import`
//! Tauri commands. Export takes a consistent `VACUUM INTO` snapshot of the
//! live SQLite pool (never the live WAL db) and never includes secrets.

use std::path::Path;

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_project::Manifest;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::deps::AppDeps;

/// Wire mirror of [`artemis_project::Manifest`] (which is `Serialize`-only).
#[derive(Debug, Serialize, JsonSchema)]
pub struct ManifestIO {
    pub format_version: u32,
    pub artemis_version: String,
    pub schema_version: u32,
    pub created_unix: u64,
    pub label: String,
    pub encrypted: bool,
    pub included_audit: bool,
    pub db_bytes: u64,
    pub blob_count: u64,
    pub blob_bytes: u64,
}

impl From<Manifest> for ManifestIO {
    fn from(m: Manifest) -> Self {
        ManifestIO {
            format_version: m.format_version,
            artemis_version: m.artemis_version,
            schema_version: m.schema_version,
            created_unix: m.created_unix,
            label: m.label,
            encrypted: m.encrypted,
            included_audit: m.included_audit,
            db_bytes: m.db_bytes,
            blob_count: m.blob_count,
            blob_bytes: m.blob_bytes,
        }
    }
}

// ---------------------------------------------------------------------------
// workspace.export
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WorkspaceExportArgs {
    /// Destination path for the `.artemis` bundle.
    pub out_path: String,
    /// Include the agent-audit log in the bundle.
    pub include_audit: bool,
    /// Encrypt the payload with this passphrase (empty/omit = unencrypted).
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Optional operator label stored in the manifest.
    #[serde(default)]
    pub label: Option<String>,
}

pub struct WorkspaceExport;

#[async_trait]
impl ToolHandler<AppDeps> for WorkspaceExport {
    fn name(&self) -> &'static str {
        "workspace.export"
    }
    fn description(&self) -> &'static str {
        "Export the current workspace to a portable .artemis bundle (consistent DB snapshot + blobs; never secrets)."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = WorkspaceExportArgs;
    type Output = ManifestIO;

    async fn call(
        &self,
        ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let data_dir = &ctx.state.data_dir;
        let snapshot = data_dir.join(format!(".export-snapshot-{}.sqlite", Uuid::now_v7()));
        let _ = std::fs::remove_file(&snapshot);
        artemis_history::vacuum_into(&ctx.state.pool, &snapshot)
            .map_err(|e| ToolError::internal(format!("snapshot: {e}")))?;

        let spec = artemis_project::ExportSpec {
            db_path: snapshot.clone(),
            blobs_dir: data_dir.join("blobs"),
            audit_path: Some(data_dir.join("artemis.audit.jsonl")),
            schema_version: artemis_history::current_schema_version(),
            label: args.label.unwrap_or_default(),
        };
        let opts = artemis_project::ExportOptions {
            include_audit: args.include_audit,
            passphrase: args.passphrase.filter(|p| !p.is_empty()),
        };
        let result = artemis_project::export(&spec, Path::new(&args.out_path), &opts);
        let _ = std::fs::remove_file(&snapshot);
        result
            .map(ManifestIO::from)
            .map_err(|e| ToolError::internal(format!("export: {e}")))
    }
}

// ---------------------------------------------------------------------------
// workspace.manifest
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WorkspaceManifestArgs {
    pub bundle_path: String,
}

pub struct WorkspaceManifest;

#[async_trait]
impl ToolHandler<AppDeps> for WorkspaceManifest {
    fn name(&self) -> &'static str {
        "workspace.manifest"
    }
    fn description(&self) -> &'static str {
        "Read a .artemis bundle's manifest without importing it (for a confirmation step)."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = WorkspaceManifestArgs;
    type Output = ManifestIO;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        artemis_project::read_manifest(Path::new(&args.bundle_path))
            .map(ManifestIO::from)
            .map_err(|e| ToolError::internal(format!("workspace.manifest: {e}")))
    }
}

// ---------------------------------------------------------------------------
// workspace.import
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WorkspaceImportArgs {
    pub bundle_path: String,
    /// Destination directory (must be empty of a workspace). Restart Artemis
    /// pointed here to open the imported workspace.
    pub dest_dir: String,
    #[serde(default)]
    pub passphrase: Option<String>,
}

pub struct WorkspaceImport;

#[async_trait]
impl ToolHandler<AppDeps> for WorkspaceImport {
    fn name(&self) -> &'static str {
        "workspace.import"
    }
    fn description(&self) -> &'static str {
        "Import a .artemis bundle into a destination directory (writes DB + blobs; restart to open it)."
    }
    fn tier(&self) -> Tier {
        Tier::High
    }
    type Args = WorkspaceImportArgs;
    type Output = ManifestIO;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        artemis_project::import(
            Path::new(&args.bundle_path),
            Path::new(&args.dest_dir),
            args.passphrase.as_deref().filter(|p| !p.is_empty()),
        )
        .map(ManifestIO::from)
        .map_err(|e| ToolError::internal(format!("workspace.import: {e}")))
    }
}
