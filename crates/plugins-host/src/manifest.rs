//! Manifest loading + validation.

use std::path::Path;

pub use artemis_plugins_api::{Capabilities, Egress, Limits, Manifest, PluginTier};

/// The `plugins-api` major version this host implements. A manifest whose `api`
/// major differs is rejected — the guest was built against an incompatible
/// protocol.
pub const HOST_API_MAJOR: u64 = 1;

/// Why a manifest was rejected. Each variant maps to something the operator (or
/// a plugin author) must fix before the plugin can load.
#[derive(Debug)]
pub enum ManifestError {
    /// The TOML did not parse.
    Parse(String),
    /// A required identity field was empty.
    EmptyField(&'static str),
    /// The manifest's `api` major version is not understood by this host.
    ApiMismatch { declared: String, host: u64 },
    /// A declared capability references something that does not exist — e.g. a
    /// `register_checks` entry that is neither `"passive"` nor `"active"`.
    UndeclaredCapability(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestError::Parse(e) => write!(f, "manifest parse error: {e}"),
            ManifestError::EmptyField(field) => write!(f, "manifest field `{field}` is empty"),
            ManifestError::ApiMismatch { declared, host } => write!(
                f,
                "manifest api version `{declared}` is incompatible with host api major {host}"
            ),
            ManifestError::UndeclaredCapability(msg) => {
                write!(f, "manifest capability error: {msg}")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

/// Read and parse a `manifest.toml`. Does not validate — call [`validate`].
pub fn read_manifest(path: &Path) -> Result<Manifest, ManifestError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ManifestError::Parse(format!("{}: {e}", path.display())))?;
    Manifest::from_toml(&text).map_err(|e| ManifestError::Parse(e.to_string()))
}

/// Parse the major component of a dotted version string (`"1"`, `"1.2.0"`).
fn major(version: &str) -> Option<u64> {
    version.split('.').next()?.trim().parse().ok()
}

/// Validate a manifest against the host's contract. Rejects:
///
/// * an empty `id`, `name`, or `entry`;
/// * an `api` major version this host does not implement;
/// * a declared capability that references something undeclarable — an
///   unknown `register_checks` kind.
///
/// Runtime "a capability used but not declared" (a guest registering a tool it
/// never asked for, or calling a tool outside its allowlist) is enforced
/// separately at activation by [`crate::capability`].
pub fn validate(m: &Manifest) -> Result<(), ManifestError> {
    if m.id.trim().is_empty() {
        return Err(ManifestError::EmptyField("id"));
    }
    if m.name.trim().is_empty() {
        return Err(ManifestError::EmptyField("name"));
    }
    if m.entry.trim().is_empty() {
        return Err(ManifestError::EmptyField("entry"));
    }

    match major(&m.api) {
        Some(HOST_API_MAJOR) => {}
        _ => {
            return Err(ManifestError::ApiMismatch {
                declared: m.api.clone(),
                host: HOST_API_MAJOR,
            })
        }
    }

    for kind in &m.capabilities.register_checks {
        if kind != "passive" && kind != "active" {
            return Err(ManifestError::UndeclaredCapability(format!(
                "register_checks lists unknown check kind `{kind}` (expected `passive` or `active`)"
            )));
        }
    }

    Ok(())
}
