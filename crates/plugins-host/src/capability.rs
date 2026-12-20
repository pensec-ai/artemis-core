//! The capability gate.
//!
//! Every guest → host call is checked against the plugin's manifest *before*
//! it reaches [`crate::api::HostServices`] or the registration accumulator. A
//! guest cannot use a capability it did not declare: this is the runtime half
//! of "a capability used but not declared" (the manifest's own consistency is
//! checked by [`crate::manifest::validate`]).

use artemis_plugins_api::{GuestCall, Manifest};

/// Reserved `egress.hosts` entry: "any host the operator's scope allows". Used
/// when a plugin's target is only known at run time (an active check probing
/// the scanned host). The scope gate at `SendEngine` still applies to every
/// request, so this never reaches beyond what the operator authorized.
pub const EGRESS_IN_SCOPE: &str = "in-scope";

/// A guest asked for something its manifest did not grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityDenied {
    /// The method that was denied, e.g. `"call_tool"`.
    pub method: &'static str,
    /// Operator-facing explanation.
    pub reason: String,
}

impl std::fmt::Display for CapabilityDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "capability denied for `{}`: {}",
            self.method, self.reason
        )
    }
}

impl std::error::Error for CapabilityDenied {}

/// Authorize a guest call against the manifest's declared capabilities.
///
/// Rules:
/// * `register_tool`   → requires `capabilities.register_tools`.
/// * `register_check`  → the kind must be listed in `capabilities.register_checks`.
/// * `add_finding`     → requires `capabilities.add_findings`.
/// * `send`            → requires `capabilities.observe` *or* a declared
///   `egress.hosts` (a plugin that wants network must have asked for it). A
///   declared list is enforced per host (`"in-scope"` = any in-scope host);
///   the actual host is still scope-checked downstream at `SendEngine`.
/// * `call_tool`       → the target name must be in `capabilities.call_tools`
///   (an explicit allowlist, never `*`).
pub fn authorize(manifest: &Manifest, call: &GuestCall) -> Result<(), CapabilityDenied> {
    let caps = &manifest.capabilities;
    match call {
        GuestCall::RegisterTool(_) => {
            if !caps.register_tools {
                return Err(deny(
                    "register_tool",
                    "manifest does not declare register_tools",
                ));
            }
        }
        GuestCall::RegisterCheck(p) => {
            let kind = p.kind.as_str();
            if !caps.register_checks.iter().any(|k| k == kind) {
                return Err(deny(
                    "register_check",
                    format!("manifest does not declare `{kind}` in register_checks"),
                ));
            }
        }
        GuestCall::AddFinding(_) => {
            if !caps.add_findings {
                return Err(deny(
                    "add_finding",
                    "manifest does not declare add_findings",
                ));
            }
        }
        GuestCall::Send(p) => {
            if !caps.observe && manifest.egress.hosts.is_empty() {
                return Err(deny(
                    "send",
                    "manifest declares neither observe nor any egress hosts",
                ));
            }
            // When the plugin declared an egress allowlist, enforce it per-host
            // (intersected with the global scope downstream): a plugin that
            // asked to reach a.com cannot reach an unrelated in-scope b.com.
            if !manifest.egress.hosts.is_empty() {
                if let Some(host) = p.request.get("host").and_then(|h| h.as_str()) {
                    if !manifest
                        .egress
                        .hosts
                        .iter()
                        .any(|allowed| egress_host_matches(host, allowed))
                    {
                        return Err(deny(
                            "send",
                            format!(
                                "target `{host}` is not in the manifest egress.hosts allowlist"
                            ),
                        ));
                    }
                }
            }
        }
        GuestCall::CallTool(p) => {
            if !caps.call_tools.iter().any(|n| n == &p.name) {
                return Err(deny(
                    "call_tool",
                    format!("`{}` is not in the manifest call_tools allowlist", p.name),
                ));
            }
        }
    }
    Ok(())
}

/// Label-boundary host match for an egress allowlist entry: `example.com`
/// matches `example.com` and `api.example.com`, not `evil-example.com`.
/// An exact IP/host entry matches only itself.
///
/// The reserved entry [`EGRESS_IN_SCOPE`] matches any host: the plugin defers
/// entirely to the global scope, which `SendEngine` enforces downstream.
fn egress_host_matches(host: &str, allowed: &str) -> bool {
    if allowed == EGRESS_IN_SCOPE {
        return true;
    }
    let bare = allowed.trim_start_matches('.');
    if bare.is_empty() {
        return true;
    }
    host.eq_ignore_ascii_case(bare)
        || (host.len() > bare.len()
            && host.as_bytes()[host.len() - bare.len() - 1] == b'.'
            && host[host.len() - bare.len()..].eq_ignore_ascii_case(bare))
}

fn deny(method: &'static str, reason: impl Into<String>) -> CapabilityDenied {
    CapabilityDenied {
        method,
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use artemis_plugins_api::{
        CallToolParams, Capabilities, Egress, Manifest, PluginTier, RegisterToolParams,
    };

    fn manifest(caps: Capabilities, egress: Egress) -> Manifest {
        Manifest {
            id: "test.plugin".into(),
            name: "Test".into(),
            version: "0.1.0".into(),
            tier: PluginTier::Subprocess,
            api: "1".into(),
            entry: "plugin".into(),
            capabilities: caps,
            egress,
            limits: None,
        }
    }

    #[test]
    fn call_tool_outside_allowlist_is_denied() {
        let m = manifest(Capabilities::default(), Egress::default());
        let call = GuestCall::CallTool(CallToolParams {
            name: "findings.list".into(),
            args: serde_json::Value::Null,
        });
        let err = authorize(&m, &call).expect_err("should be denied");
        assert_eq!(err.method, "call_tool");
    }

    #[test]
    fn call_tool_in_allowlist_is_permitted() {
        let m = manifest(
            Capabilities {
                call_tools: vec!["findings.list".into()],
                ..Default::default()
            },
            Egress::default(),
        );
        let call = GuestCall::CallTool(CallToolParams {
            name: "findings.list".into(),
            args: serde_json::Value::Null,
        });
        assert!(authorize(&m, &call).is_ok());
    }

    #[test]
    fn send_enforces_declared_egress_hosts() {
        use artemis_plugins_api::SendParams;
        let m = manifest(
            Capabilities {
                observe: true,
                ..Default::default()
            },
            Egress {
                hosts: vec!["example.com".into()],
            },
        );
        let allowed = GuestCall::Send(SendParams {
            request: serde_json::json!({"host": "api.example.com", "port": 443}),
        });
        assert!(
            authorize(&m, &allowed).is_ok(),
            "in-allowlist host permitted"
        );

        let denied = GuestCall::Send(SendParams {
            request: serde_json::json!({"host": "evil.com", "port": 443}),
        });
        let err = authorize(&m, &denied).expect_err("off-allowlist host denied");
        assert_eq!(err.method, "send");

        // Lookalike must not match the suffix on a non-label boundary.
        let lookalike = GuestCall::Send(SendParams {
            request: serde_json::json!({"host": "evil-example.com", "port": 443}),
        });
        assert!(authorize(&m, &lookalike).is_err());
    }

    #[test]
    fn register_tool_requires_declaration() {
        let undeclared = manifest(Capabilities::default(), Egress::default());
        let call = GuestCall::RegisterTool(RegisterToolParams {
            name: "x".into(),
            description: String::new(),
            schema: serde_json::Value::Null,
            tier: Default::default(),
        });
        assert!(authorize(&undeclared, &call).is_err());

        let declared = manifest(
            Capabilities {
                register_tools: true,
                ..Default::default()
            },
            Egress::default(),
        );
        assert!(authorize(&declared, &call).is_ok());
    }

    #[test]
    fn in_scope_egress_defers_to_the_global_scope() {
        let m = manifest(
            Capabilities::default(),
            Egress {
                hosts: vec![EGRESS_IN_SCOPE.to_string()],
            },
        );
        for host in ["example.com", "10.0.0.5", "api.target.test"] {
            let call = GuestCall::Send(artemis_plugins_api::SendParams {
                request: serde_json::json!({ "host": host, "port": 443 }),
            });
            assert!(
                authorize(&m, &call).is_ok(),
                "{host} should pass the plugin gate"
            );
        }
    }
}
