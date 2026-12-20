pub mod api;
pub mod capability;
pub mod limits;
pub mod manifest;
pub mod registration;
pub mod tier_a;
pub mod tier_b;
pub mod tier_c;

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context};
use artemis_capability_bus::{DynTool, ToolRegistry};
use artemis_plugins_api::{
    ActiveTarget, Capabilities, CheckKind, Egress, GuestCall, InspectExchangeParams, Manifest,
    PluginTier, RegisterCheckParams, RegisterToolParams, RunCheckParams,
};
use tokio::sync::Mutex;

pub use api::HostServices;
pub use capability::{authorize, CapabilityDenied};
pub use limits::EffectiveLimits;
pub use manifest::{validate, ManifestError, HOST_API_MAJOR};

/// The exact acknowledgement a caller must pass to enable Tier B (subprocess)
/// plugins. Requiring this precise phrase — rather than a bare `true` — makes
/// enabling an unmistakable, deliberate act: a UI or API that flips the toggle
/// must state, in these words, what it is turning on. See
/// [`PluginHost::enable_subprocess_plugins`].
pub const SUBPROCESS_CONSENT_ACK: &str =
    "I understand that subprocess plugins run unsandboxed native code with my full user privileges";

/// Filename (under the plugin directory) that persists the subprocess opt-in.
const SUBPROCESS_CONSENT_FILE: &str = ".allow_subprocess_plugins";
pub use registration::{
    GuestTransport, PluginRegistrations, PluginToolShim, RegisteredCheck, RegisteredTool,
};

/// A loaded plugin's identity — its manifest `id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PluginId(pub String);

impl std::fmt::Display for PluginId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for PluginId {
    fn from(s: &str) -> Self {
        PluginId(s.to_string())
    }
}

/// Lifecycle state of a loaded plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginState {
    /// Activated; its registrations are live in the registry.
    Loaded,
    /// Disabled after a fault (kill switch); registrations removed. Reserved
    /// for the resource-bound enforcement paths of Tiers A/C.
    Quarantined,
}

/// A snapshot describing one loaded plugin, for `plugins.list` and the
/// Extensions UI.
#[derive(Debug, Clone)]
pub struct PluginInfo {
    pub id: PluginId,
    pub name: String,
    /// Plugin version from the manifest (informational).
    pub version: String,
    pub tier: PluginTier,
    pub state: PluginState,
    /// The capability bundle the operator approved.
    pub capabilities: Capabilities,
    /// Declared egress.
    pub egress: Egress,
    /// Tool names this plugin contributed to the registry.
    pub tools: Vec<String>,
    /// Scanner-check names this plugin registered. Passive checks run on
    /// proxied traffic, active checks alongside an active scan.
    pub checks: Vec<String>,
}

/// A plugin folder found in the managed plugin directory, loaded or not — what
/// the Extensions tab offers to load, with what its manifest would grant.
#[derive(Debug, Clone)]
pub struct InstalledPlugin {
    /// Folder name under the plugin directory (what `load` takes).
    pub folder: String,
    /// The parsed manifest, or why it could not be read / is invalid.
    pub manifest: Result<Manifest, String>,
    /// Whether a plugin with this manifest id is currently loaded.
    pub loaded: bool,
}

/// What one plugin scanner check did when the host ran it.
#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub plugin: PluginId,
    pub check: String,
    /// The check's informational return value, or why it failed. A failing
    /// check never affects the others.
    pub result: Result<serde_json::Value, String>,
}

/// One live plugin owned by the host.
struct LoadedPlugin {
    manifest: Manifest,
    state: PluginState,
    transport: Arc<dyn GuestTransport>,
    tools: Vec<String>,
    checks: Vec<RegisteredCheck>,
}

/// The plugin host.
///
/// Owns the loaded set and holds a handle to the shared [`ToolRegistry`] and
/// the [`HostServices`] implementation. Generic over the registry context
/// `Ctx` so it is reusable with any Artemis state (the real `AppDeps`, or `()`
/// in tests).
pub struct PluginHost<Ctx: Send + Sync + 'static> {
    registry: Arc<ToolRegistry<Ctx>>,
    services: Arc<dyn HostServices>,
    plugin_dir: PathBuf,
    /// Operator opt-in to Tier B (subprocess) plugins, persisted per-install in
    /// the plugin directory. Defaults **off**: subprocess plugins run
    /// unsandboxed native code, so they load only after an explicit,
    /// acknowledged enable (see [`SUBPROCESS_CONSENT_ACK`]).
    allow_subprocess: AtomicBool,
    loaded: Mutex<std::collections::HashMap<String, LoadedPlugin>>,
}

impl<Ctx: Send + Sync + 'static> PluginHost<Ctx> {
    /// Construct a host over a shared registry, a services implementation, and
    /// the local plugin directory. The persisted subprocess opt-in (if any) is
    /// read from the plugin directory; absent or unreadable, it defaults off.
    pub fn new(
        registry: Arc<ToolRegistry<Ctx>>,
        services: Arc<dyn HostServices>,
        plugin_dir: impl Into<PathBuf>,
    ) -> Self {
        let plugin_dir = plugin_dir.into();
        let allow_subprocess = read_subprocess_consent(&plugin_dir);
        PluginHost {
            registry,
            services,
            plugin_dir,
            allow_subprocess: AtomicBool::new(allow_subprocess),
            loaded: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The local plugin directory this host loads from.
    pub fn plugin_dir(&self) -> &Path {
        &self.plugin_dir
    }

    /// Whether Tier B (subprocess) plugins are currently allowed to load.
    pub fn subprocess_plugins_allowed(&self) -> bool {
        self.allow_subprocess.load(Ordering::Relaxed)
    }

    /// Enable Tier B (subprocess) plugin loading. This is the deliberate,
    /// unmistakable consent step: `acknowledgement` must equal
    /// [`SUBPROCESS_CONSENT_ACK`] verbatim, or the call is refused and nothing
    /// changes. On success the opt-in is persisted in the plugin directory so
    /// it survives a restart. Subprocess plugins run arbitrary native code with
    /// the operator's full privileges — there is no sandbox.
    pub fn enable_subprocess_plugins(&self, acknowledgement: &str) -> anyhow::Result<()> {
        if acknowledgement != SUBPROCESS_CONSENT_ACK {
            return Err(anyhow!(
                "subprocess plugins are unsandboxed arbitrary-code execution and stay disabled \
                 until explicitly acknowledged; the acknowledgement text did not match"
            ));
        }
        self.allow_subprocess.store(true, Ordering::Relaxed);
        self.persist_subprocess_consent(true)
    }

    /// Disable Tier B (subprocess) plugin loading and persist the choice.
    /// Already-loaded subprocess plugins are unaffected until unloaded.
    pub fn disable_subprocess_plugins(&self) -> anyhow::Result<()> {
        self.allow_subprocess.store(false, Ordering::Relaxed);
        self.persist_subprocess_consent(false)
    }

    /// Write the subprocess opt-in to its marker file (best-effort create of the
    /// plugin directory first).
    fn persist_subprocess_consent(&self, allowed: bool) -> anyhow::Result<()> {
        let _ = std::fs::create_dir_all(&self.plugin_dir);
        let marker = self.plugin_dir.join(SUBPROCESS_CONSENT_FILE);
        if allowed {
            std::fs::write(&marker, SUBPROCESS_CONSENT_ACK.as_bytes())
                .with_context(|| format!("persisting subprocess opt-in to {}", marker.display()))?;
        } else if marker.exists() {
            std::fs::remove_file(&marker)
                .with_context(|| format!("clearing subprocess opt-in {}", marker.display()))?;
        }
        Ok(())
    }

    /// Load a plugin from a directory or a manifest path.
    ///
    /// `path` may be absolute or relative to the host's plugin directory, and
    /// may name either the plugin directory (its `manifest.toml` is read) or a
    /// manifest file directly. The flow is: read + validate the manifest → spin
    /// up the tier runtime → run `activate` → commit the guest's tool
    /// registrations into the registry, tagged with the returned [`PluginId`].
    ///
    /// Commit is **all-or-nothing**: a tool-name collision (with a native tool,
    /// another plugin, or within the plugin's own set) aborts the load, tears
    /// down the runtime, and registers nothing.
    pub async fn load(&self, path: impl AsRef<Path>) -> anyhow::Result<PluginId> {
        let (manifest_path, base_dir) = self.resolve_manifest_path(path.as_ref())?;

        if !manifest_path.is_file() {
            return Err(anyhow!("no plugin found at {}", manifest_path.display()));
        }
        let m = manifest::read_manifest(&manifest_path)
            .map_err(|e| anyhow!("{e}"))
            .with_context(|| format!("reading {}", manifest_path.display()))?;
        validate(&m).map_err(|e| anyhow!("{e}"))?;

        {
            let loaded = self.loaded.lock().await;
            if loaded.contains_key(&m.id) {
                return Err(anyhow!("plugin `{}` is already loaded", m.id));
            }
        }

        // Confine the manifest `entry` to the plugin's own directory before it
        // is ever spawned (Tier B) or read-and-eval'd (Tier A): an absolute or
        // `..`-laden `entry`, or a symlink pointing outside, would otherwise
        // let a manifest run/read any file on disk.
        let entry = resolve_entry(&base_dir, &m.entry)?;

        // Tier B (subprocess) is unsandboxed arbitrary-code execution and is
        // default-off: refuse to spawn one unless the operator has explicitly
        // opted in. Tier A (sandboxed QuickJS) loads regardless.
        if m.tier == PluginTier::Subprocess && !self.subprocess_plugins_allowed() {
            return Err(anyhow!(
                "plugin `{}` is a subprocess (Tier B) plugin: these run arbitrary native code \
                 with your full user privileges and are not sandboxed, so they are disabled by \
                 default. Enable subprocess plugins explicitly to load it.",
                m.id
            ));
        }

        let manifest = Arc::new(m);

        // Spin up the matching tier runtime and run the activate handshake.
        let (transport, registrations): (Arc<dyn GuestTransport>, PluginRegistrations) =
            match manifest.tier {
                PluginTier::Subprocess => {
                    let (sub, regs) =
                        tier_b::Subprocess::spawn(&entry, manifest.clone(), self.services.clone())
                            .await?;
                    (sub, regs)
                }
                PluginTier::TierA => {
                    tier_a::load(&entry, manifest.clone(), self.services.clone()).await?
                }
                PluginTier::Wasm => {
                    tier_c::load(&entry, manifest.clone(), self.services.clone()).await?
                }
            };

        // Commit the registrations into the shared registry, all-or-nothing.
        match self.commit(&manifest, &transport, &registrations).await {
            Ok(tool_names) => {
                let id = PluginId(manifest.id.clone());
                let plugin = LoadedPlugin {
                    manifest: (*manifest).clone(),
                    state: PluginState::Loaded,
                    transport,
                    tools: tool_names,
                    checks: registrations.checks,
                };
                self.loaded.lock().await.insert(manifest.id.clone(), plugin);
                tracing::info!(plugin = %manifest.id, "plugin loaded");
                Ok(id)
            }
            Err(e) => {
                transport.shutdown().await;
                Err(e)
            }
        }
    }

    /// Commit a plugin's tool registrations. Returns the committed tool names,
    /// or an error (having registered nothing) on a name collision.
    async fn commit(
        &self,
        manifest: &Manifest,
        transport: &Arc<dyn GuestTransport>,
        registrations: &PluginRegistrations,
    ) -> anyhow::Result<Vec<String>> {
        // Every tier funnels its registrations through the capability gate
        // here, so a guest cannot register a tool, or a check kind, its
        // manifest did not declare. (Tier B also gates each message as it
        // arrives; Tiers A and C collect registrations in-process.)
        for t in &registrations.tools {
            capability::authorize(
                manifest,
                &GuestCall::RegisterTool(RegisterToolParams {
                    name: t.name.clone(),
                    description: t.description.clone(),
                    schema: t.schema.clone(),
                    tier: t.tier,
                }),
            )
            .map_err(|d| anyhow!("plugin `{}`: {d}", manifest.id))?;
        }
        for c in &registrations.checks {
            capability::authorize(
                manifest,
                &GuestCall::RegisterCheck(RegisterCheckParams {
                    name: c.name.clone(),
                    kind: c.kind,
                    description: c.description.clone(),
                }),
            )
            .map_err(|d| anyhow!("plugin `{}`: {d}", manifest.id))?;
        }

        // Pre-flight: reject collisions before touching the registry so the
        // commit is atomic.
        let mut seen = HashSet::new();
        for t in &registrations.tools {
            if !seen.insert(t.name.clone()) {
                return Err(anyhow!(
                    "plugin `{}` registered tool `{}` twice",
                    manifest.id,
                    t.name
                ));
            }
            if self.registry.contains(&t.name) {
                return Err(anyhow!(
                    "plugin `{}` tool `{}` collides with an already-registered tool",
                    manifest.id,
                    t.name
                ));
            }
        }

        let mut committed = Vec::with_capacity(registrations.tools.len());
        for t in &registrations.tools {
            let description = describe_with_schema(&t.description, &t.schema);
            let shim = PluginToolShim::new(
                &t.name,
                &description,
                registration::map_tier(t.tier),
                transport.clone(),
            );
            let dyn_tool: Arc<dyn DynTool<Ctx>> = Arc::new(shim);
            self.registry.register_dyn(dyn_tool);
            committed.push(t.name.clone());
        }
        Ok(committed)
    }

    /// Unload a plugin: remove exactly its tool names from the registry and
    /// stop its runtime. Returns `false` if no plugin with that id was loaded.
    pub async fn unload(&self, id: &PluginId) -> anyhow::Result<bool> {
        let plugin = {
            let mut loaded = self.loaded.lock().await;
            loaded.remove(&id.0)
        };
        let Some(plugin) = plugin else {
            return Ok(false);
        };

        for name in &plugin.tools {
            self.registry.remove(name);
        }
        plugin.transport.shutdown().await;
        tracing::info!(plugin = %id, "plugin unloaded");
        Ok(true)
    }

    /// Snapshot of every loaded plugin.
    pub async fn list(&self) -> Vec<PluginInfo> {
        let loaded = self.loaded.lock().await;
        loaded
            .values()
            .map(|p| PluginInfo {
                id: PluginId(p.manifest.id.clone()),
                name: p.manifest.name.clone(),
                version: p.manifest.version.clone(),
                tier: p.manifest.tier,
                state: p.state,
                capabilities: p.manifest.capabilities.clone(),
                egress: p.manifest.egress.clone(),
                tools: p.tools.clone(),
                checks: p.checks.iter().map(|c| c.name.clone()).collect(),
            })
            .collect()
    }

    /// Whether any loaded plugin registered a check of `kind` (cheap; lets a
    /// driver skip loading exchange bytes when there is nothing to run).
    pub async fn has_checks(&self, kind: CheckKind) -> bool {
        self.loaded
            .lock()
            .await
            .values()
            .any(|p| p.checks.iter().any(|c| c.kind == kind))
    }

    /// Run every loaded plugin's **passive** checks over one recorded
    /// exchange. Only plugins whose manifest declares `observe` see traffic;
    /// the others' passive checks are skipped. Checks report by filing
    /// findings (`add_finding`, itself capability-gated).
    pub async fn run_passive_checks(&self, exchange: &InspectExchangeParams) -> Vec<CheckOutcome> {
        let input = serde_json::to_value(exchange).unwrap_or(serde_json::Value::Null);
        self.run_checks(CheckKind::Passive, input, None, |m| m.capabilities.observe)
            .await
    }

    /// Run every loaded plugin's **active** checks against `target`. Their
    /// traffic goes through `send`, which is egress- and scope-gated.
    /// `only`, when given, restricts the run to the named checks.
    pub async fn run_active_checks(
        &self,
        target: &ActiveTarget,
        only: Option<&[String]>,
    ) -> Vec<CheckOutcome> {
        let input = serde_json::to_value(target).unwrap_or(serde_json::Value::Null);
        self.run_checks(CheckKind::Active, input, only, |_| true)
            .await
    }

    async fn run_checks(
        &self,
        kind: CheckKind,
        input: serde_json::Value,
        only: Option<&[String]>,
        eligible: impl Fn(&Manifest) -> bool,
    ) -> Vec<CheckOutcome> {
        // Snapshot the work, then release the lock: a check may take up to its
        // wall-clock bound and must not block load/unload/list meanwhile.
        let work: Vec<(PluginId, Arc<dyn GuestTransport>, Vec<String>)> = {
            let loaded = self.loaded.lock().await;
            loaded
                .values()
                .filter(|p| p.state == PluginState::Loaded)
                .filter_map(|p| {
                    let names: Vec<String> = p
                        .checks
                        .iter()
                        .filter(|c| c.kind == kind)
                        .filter(|c| only.is_none_or(|o| o.iter().any(|n| n == &c.name)))
                        .map(|c| c.name.clone())
                        .collect();
                    if names.is_empty() {
                        return None;
                    }
                    if !eligible(&p.manifest) {
                        tracing::debug!(
                            plugin = %p.manifest.id,
                            "skipping passive checks: manifest does not declare observe"
                        );
                        return None;
                    }
                    Some((PluginId(p.manifest.id.clone()), p.transport.clone(), names))
                })
                .collect()
        };

        let mut out = Vec::new();
        for (plugin, transport, names) in work {
            for name in names {
                let result = transport
                    .run_check(RunCheckParams {
                        name: name.clone(),
                        kind,
                        input: input.clone(),
                    })
                    .await
                    .map_err(|e| format!("{e:#}"));
                if let Err(e) = &result {
                    tracing::warn!(plugin = %plugin, check = %name, error = %e, "plugin check failed");
                }
                out.push(CheckOutcome {
                    plugin: plugin.clone(),
                    check: name,
                    result,
                });
            }
        }
        out
    }

    /// Every plugin folder in the managed plugin directory (a subdirectory with
    /// a `manifest.toml`), sorted by folder name, with its manifest validated
    /// as `load` would and whether it is loaded. Hidden entries are skipped;
    /// an unreadable directory yields an empty list.
    pub async fn installed(&self) -> Vec<InstalledPlugin> {
        let loaded: HashSet<String> = self.loaded.lock().await.keys().cloned().collect();
        let Ok(entries) = std::fs::read_dir(&self.plugin_dir) else {
            return Vec::new();
        };
        let mut out: Vec<InstalledPlugin> = entries
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .filter_map(|e| {
                let folder = e.file_name().to_string_lossy().into_owned();
                let manifest_path = e.path().join("manifest.toml");
                if folder.starts_with('.') || !manifest_path.is_file() {
                    return None;
                }
                let manifest = manifest::read_manifest(&manifest_path)
                    .and_then(|m| validate(&m).map(|()| m))
                    .map_err(|e| e.to_string());
                let is_loaded = manifest
                    .as_ref()
                    .map(|m| loaded.contains(&m.id))
                    .unwrap_or(false);
                Some(InstalledPlugin {
                    folder,
                    manifest,
                    loaded: is_loaded,
                })
            })
            .collect();
        out.sort_by(|a, b| a.folder.cmp(&b.folder));
        out
    }

    /// Whether a plugin with this id is currently loaded.
    pub async fn is_loaded(&self, id: &PluginId) -> bool {
        self.loaded.lock().await.contains_key(&id.0)
    }

    /// Resolve the input path to `(manifest_path, base_dir)`, **confined to the
    /// plugin directory**. Loading is restricted to managed plugins: absolute
    /// paths and `..` traversal are rejected, and a canonical-prefix check
    /// catches symlink escapes. Without this, `plugins.load` could spawn any
    /// executable on disk (RCE).
    fn resolve_manifest_path(&self, input: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
        use std::path::Component;
        if input.is_absolute() || input.has_root() {
            anyhow::bail!(
                "plugin path must be relative to the plugin directory (got absolute `{}`)",
                input.display()
            );
        }
        if input.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::Prefix(_) | Component::RootDir
            )
        }) {
            anyhow::bail!(
                "plugin path must not contain `..` or a root/prefix: `{}`",
                input.display()
            );
        }
        let resolved = self.plugin_dir.join(input);
        // Defense-in-depth: the canonicalised target must stay within the
        // (canonicalised) plugin directory — catches symlink escapes.
        let base_canon = self
            .plugin_dir
            .canonicalize()
            .unwrap_or_else(|_| self.plugin_dir.clone());
        if let Ok(rc) = resolved.canonicalize() {
            if !rc.starts_with(&base_canon) {
                anyhow::bail!(
                    "plugin path escapes the plugin directory: `{}`",
                    input.display()
                );
            }
        }
        if resolved.is_dir() {
            Ok((resolved.join("manifest.toml"), resolved))
        } else {
            let base = resolved
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.plugin_dir.clone());
            Ok((resolved, base))
        }
    }
}

/// The registry publishes a permissive input schema for plugin tools (see
/// [`registration`]), so fold the plugin's own argument schema into the
/// description that MCP clients and Arti read, letting them call it correctly.
fn describe_with_schema(description: &str, schema: &serde_json::Value) -> String {
    let has_props = schema
        .get("properties")
        .and_then(|p| p.as_object())
        .is_some_and(|p| !p.is_empty());
    if !has_props {
        return description.to_string();
    }
    let schema = serde_json::to_string(schema).unwrap_or_default();
    if description.is_empty() {
        format!("Arguments (JSON Schema): {schema}")
    } else {
        format!("{description}\n\nArguments (JSON Schema): {schema}")
    }
}

/// Resolve a manifest's `entry`, **confined to the plugin's own directory**.
///
/// The manifest ships with the plugin, so `entry` is attacker-controlled. This
/// mirrors the load-path confinement in
/// [`PluginHost::resolve_manifest_path`]: an absolute `entry`, or one with a
/// `..` / root / prefix component, is rejected up front; after joining it onto
/// `base_dir` the result is canonicalised and asserted to stay within the
/// canonical `base_dir`, which catches a symlink pointing outside. Applies to
/// both tiers (Tier B would otherwise spawn, Tier A read-and-eval, any file).
fn resolve_entry(base_dir: &Path, entry: &str) -> anyhow::Result<PathBuf> {
    let entry_path = Path::new(entry);
    // `Path::is_absolute()` is host-specific: on Windows a POSIX-style
    // `/usr/bin/x` is NOT absolute (it has no drive letter) but still resolves
    // against the current drive root, so `has_root()` catches a leading `/` or
    // `\` too. This keeps the rejection consistent across platforms for an
    // attacker-controlled, cross-platform manifest.
    if entry_path.is_absolute() || entry_path.has_root() {
        anyhow::bail!(
            "manifest `entry` must be relative to the plugin directory (got absolute `{entry}`)"
        );
    }
    if entry_path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::Prefix(_) | Component::RootDir
        )
    }) {
        anyhow::bail!("manifest `entry` must not contain `..` or a root/prefix: `{entry}`");
    }

    let joined = base_dir.join(entry_path);
    let base_canon = base_dir
        .canonicalize()
        .with_context(|| format!("canonicalising plugin directory {}", base_dir.display()))?;
    let entry_canon = joined.canonicalize().map_err(|e| {
        anyhow!(
            "manifest `entry` `{entry}` does not resolve to a file inside the plugin directory: {e}"
        )
    })?;
    if !entry_canon.starts_with(&base_canon) {
        anyhow::bail!("manifest `entry` `{entry}` escapes the plugin directory");
    }
    // The confinement check above needs the canonical path, but the value we
    // return is used to launch (Tier B) or read (Tier A) the entry. On Windows
    // `canonicalize` yields a `\\?\` verbatim path, which some interpreters —
    // Node 18 tolerated it, Node 22+ rejects it with `EISDIR … lstat 'C:'` —
    // cannot resolve as a script path. Strip the prefix for a plain path that
    // still points at the same (already-confined) file.
    Ok(dunce::simplified(&entry_canon).to_path_buf())
}

/// Read the persisted subprocess opt-in marker. Any read error (missing file,
/// permission) is treated as "not opted in" — the safe default.
fn read_subprocess_consent(plugin_dir: &Path) -> bool {
    // Require the marker to CONTAIN the exact acknowledgement text, not merely
    // exist. A bare or garbage file — e.g. one planted by any other
    // arbitrary-write path — must not count as consent to run unsandboxed
    // native code; only `enable_subprocess_plugins` writes the real token.
    match std::fs::read_to_string(plugin_dir.join(SUBPROCESS_CONSENT_FILE)) {
        Ok(s) => s.trim() == SUBPROCESS_CONSENT_ACK,
        Err(_) => false,
    }
}
