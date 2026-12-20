//! The host-side service surface a plugin is granted.
//!
//! [`HostServices`] is what the host can do *for* a plugin — the privileged
//! operations a guest asks for over the tier transport. Every method is a
//! re-entry into the real Artemis machinery and is implemented by the
//! orchestrator over `AppDeps`:
//!
//! * [`HostServices::send`] goes through `SendEngine`, so scope + rate limits
//!   apply and a plugin can never reach the network directly.
//! * [`HostServices::call_tool`] re-enters bus dispatch (gateway + audit).
//! * [`HostServices::add_finding`] goes through the `FindingStore` (dedup).
//!
//! The plugin host crate stays decoupled from `AppDeps` by depending only on
//! this trait; tests supply a mock. The capability gate in
//! [`crate::capability`] runs *before* any of these methods, so an
//! implementation may assume the manifest declared the capability — it still
//! enforces scope/approval in its own right.

use async_trait::async_trait;

/// Privileged operations the host performs on a guest's behalf.
#[async_trait]
pub trait HostServices: Send + Sync {
    /// Send a request through the host's `SendEngine` (scope-gated). The
    /// argument and result are the guest-facing JSON shapes of a request /
    /// response.
    async fn send(&self, req: serde_json::Value) -> anyhow::Result<serde_json::Value>;

    /// Call another bus tool by name, re-entering dispatch + gateway + audit.
    async fn call_tool(
        &self,
        name: &str,
        args: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value>;

    /// File a finding. The host tags `source = "plugin:<id>"` before this is
    /// called; the implementation routes it through the `FindingStore`.
    fn add_finding(&self, finding: artemis_findings::Finding) -> anyhow::Result<()>;
}
