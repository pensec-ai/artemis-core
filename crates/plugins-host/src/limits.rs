//! Host-side resource-bound clamping.
//!
//! A plugin's `[limits]` are **attacker-controlled**: the manifest ships with
//! the plugin, so a hostile or buggy plugin can request an enormous memory
//! ceiling or a multi-hour wall-clock deadline. The host therefore treats each
//! declared limit as a *request* and clamps it to a hard host maximum —
//! `effective = min(requested.unwrap_or(default), HOST_MAX)`. A manifest can
//! only ever *lower* a bound below the default; it can never raise one past the
//! host ceiling.
//!
//! There is deliberately no CPU-time clamp: CPU accounting is not enforceable
//! on the runtimes the host actually runs (see
//! [`artemis_plugins_api::Limits`]). Wall-clock time is the enforced time
//! bound, and the subprocess/interpreter is torn down when it is exceeded.

use artemis_plugins_api::Limits;

/// Default wall-clock deadline when a manifest sets no `wall_ms`.
pub const DEFAULT_WALL_MS: u64 = 5_000;
/// Default memory ceiling when a manifest sets no `mem_mb`.
pub const DEFAULT_MEM_MB: u64 = 64;

/// Hard upper bound on the wall-clock deadline, regardless of what the manifest
/// requests. 30s comfortably covers a slow activate handshake or a heavy tool
/// call while still guaranteeing a wedged plugin is eventually torn down.
pub const HOST_MAX_WALL_MS: u64 = 30_000;
/// Hard upper bound on a plugin's memory ceiling (megabytes).
pub const HOST_MAX_MEM_MB: u64 = 512;

/// The effective, clamped limits the host enforces for a plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// Wall-clock deadline in milliseconds (`1..=HOST_MAX_WALL_MS`).
    pub wall_ms: u64,
    /// Memory ceiling in megabytes (`1..=HOST_MAX_MEM_MB`).
    pub mem_mb: u64,
}

impl EffectiveLimits {
    /// Clamp a manifest's optional limits to the host maxima, filling in the
    /// defaults for anything the manifest left unset. A zero request is treated
    /// as "unset" (clamped up to at least 1) so a `wall_ms = 0` cannot create a
    /// zero-length deadline that fires instantly.
    pub fn from_manifest(limits: Option<Limits>) -> Self {
        let requested_wall = limits.and_then(|l| l.wall_ms).unwrap_or(DEFAULT_WALL_MS);
        let requested_mem = limits.and_then(|l| l.mem_mb).unwrap_or(DEFAULT_MEM_MB);
        EffectiveLimits {
            wall_ms: requested_wall.clamp(1, HOST_MAX_WALL_MS),
            mem_mb: requested_mem.clamp(1, HOST_MAX_MEM_MB),
        }
    }

    /// The memory ceiling in bytes.
    pub fn mem_bytes(&self) -> usize {
        (self.mem_mb as usize).saturating_mul(1024 * 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_limits_use_defaults() {
        let e = EffectiveLimits::from_manifest(None);
        assert_eq!(e.wall_ms, DEFAULT_WALL_MS);
        assert_eq!(e.mem_mb, DEFAULT_MEM_MB);
    }

    #[test]
    fn huge_requests_are_clamped_to_host_max() {
        let e = EffectiveLimits::from_manifest(Some(Limits {
            wall_ms: Some(u64::MAX),
            mem_mb: Some(1_000_000),
        }));
        assert_eq!(e.wall_ms, HOST_MAX_WALL_MS, "wall_ms clamped to host max");
        assert_eq!(e.mem_mb, HOST_MAX_MEM_MB, "mem_mb clamped to host max");
    }

    #[test]
    fn small_requests_are_respected() {
        let e = EffectiveLimits::from_manifest(Some(Limits {
            wall_ms: Some(250),
            mem_mb: Some(8),
        }));
        assert_eq!(e.wall_ms, 250);
        assert_eq!(e.mem_mb, 8);
    }

    #[test]
    fn zero_is_floored_to_one() {
        let e = EffectiveLimits::from_manifest(Some(Limits {
            wall_ms: Some(0),
            mem_mb: Some(0),
        }));
        assert_eq!(
            e.wall_ms, 1,
            "a zero wall_ms must not create an instant deadline"
        );
        assert_eq!(e.mem_mb, 1);
    }
}
