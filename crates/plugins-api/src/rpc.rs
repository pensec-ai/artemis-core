//! The JSON-RPC 2.0 wire protocol shared between the host and a guest plugin:
//! line-delimited, one JSON object per line. Host and guest are symmetric peers
//! — either may originate a [`Request`] ([`HostCall`] / [`GuestCall`]) and the
//! peer answers with a [`Response`] echoing the `id`.
//!
//! The handshake: the host sends `activate`; the guest emits its `register_*`
//! calls, then answers the `activate` request — that reply is the
//! activate-complete signal, after which the host commits the registrations.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The only JSON-RPC version this protocol speaks.
pub const JSONRPC_VERSION: &str = "2.0";

/// The `plugins-api` major version the host implements. A guest whose manifest
/// `api` major differs is rejected at load.
pub const API_VERSION: &str = "1";

/// Risk tier a guest requests for a tool it registers. Mirrors the bus's own
/// tier enum without depending on it, keeping this crate guest-facing-only.
/// The host maps it onto `capability_bus::Tier`, never below the manifest
/// ceiling.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolTier {
    /// Auto-approved.
    #[default]
    Low,
    /// Auto-approved under the current policy.
    Medium,
    /// Operator-confirmed on every call.
    High,
}

/// Kind of scanner check a guest registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    Passive,
    Active,
}

impl CheckKind {
    /// The manifest `register_checks` string form.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckKind::Passive => "passive",
            CheckKind::Active => "active",
        }
    }
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

/// A JSON-RPC 2.0 request (or notification, when `id` is absent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub jsonrpc: String,
    /// Correlation id. `None` for a fire-and-forget notification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub params: Value,
}

impl Request {
    /// Build a request with the given correlation id.
    pub fn new(id: u64, method: impl Into<String>, params: Value) -> Self {
        Request {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: Some(id),
            method: method.into(),
            params,
        }
    }
}

/// A JSON-RPC 2.0 response. Exactly one of `result` / `error` is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub jsonrpc: String,
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    /// A success response for `id`.
    pub fn ok(id: Option<u64>, result: Value) -> Self {
        Response {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// An error response for `id`.
    pub fn err(id: Option<u64>, code: i64, message: impl Into<String>) -> Self {
        Response {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// A JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Capability violation: the guest asked for something its manifest did not
/// declare. JSON-RPC application error code.
pub const ERR_CAPABILITY_DENIED: i64 = -32001;
/// Malformed or unroutable call.
pub const ERR_BAD_REQUEST: i64 = -32602;
/// The host failed to service the call.
pub const ERR_HOST_FAILURE: i64 = -32000;

// ---------------------------------------------------------------------------
// Typed calls
// ---------------------------------------------------------------------------

/// Parameters of `activate`: the handshake context handed to the guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateParams {
    /// The id the host loaded this plugin under (the manifest id).
    pub plugin_id: String,
    /// The host's `plugins-api` major version.
    pub api_version: String,
}

/// Parameters of `call_tool` (both directions): invoke a tool by name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallToolParams {
    pub name: String,
    #[serde(default)]
    pub args: Value,
}

/// Parameters of `inspect_exchange`: hand a recorded exchange to a hook. This
/// is also the `input` a passive check receives via [`RunCheckParams`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectExchangeParams {
    pub exchange_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_b64: Option<String>,
    /// Connection metadata the raw bytes do not carry (`http`/`https`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// The `input` an active check receives via [`RunCheckParams`]: the target
/// being scanned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// `scheme://host[:port]` (default ports omitted), no trailing slash.
    #[serde(rename = "baseUrl")]
    pub base_url: String,
    /// The seed request-target (path + optional `?query`) the scan started from.
    #[serde(default)]
    pub path: String,
}

impl ActiveTarget {
    /// Build a target, deriving `baseUrl` (default ports omitted).
    pub fn new(scheme: &str, host: &str, port: u16, path: &str) -> Self {
        let default_port = matches!((scheme, port), ("https", 443) | ("http", 80));
        let base_url = if default_port {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        };
        ActiveTarget {
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            base_url,
            path: path.to_string(),
        }
    }
}

/// Parameters of `run_check`: invoke one guest-registered scanner check. The
/// check reports by filing findings (`add_finding`); its return value is
/// informational. `input` is an [`InspectExchangeParams`] for a passive check
/// and an [`ActiveTarget`] for an active one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunCheckParams {
    pub name: String,
    pub kind: CheckKind,
    #[serde(default)]
    pub input: Value,
}

/// Parameters of `register_tool`: the guest contributes a bus tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterToolParams {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// JSON Schema for the tool's arguments.
    #[serde(default)]
    pub schema: Value,
    /// Requested risk tier (clamped host-side to the manifest ceiling).
    #[serde(default)]
    pub tier: ToolTier,
}

/// Parameters of `register_check`: the guest contributes a scanner check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterCheckParams {
    pub name: String,
    pub kind: CheckKind,
    #[serde(default)]
    pub description: String,
}

/// Parameters of `add_finding`: file a finding. `finding` is the guest-facing
/// JSON shape of a finding; the host deserialises it into its own type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddFindingParams {
    pub finding: Value,
}

/// Parameters of `send`: egress a request through the host's `SendEngine`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendParams {
    pub request: Value,
}

/// A host → guest call.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum HostCall {
    Activate(ActivateParams),
    CallTool(CallToolParams),
    InspectExchange(InspectExchangeParams),
    RunCheck(RunCheckParams),
}

impl HostCall {
    /// The JSON-RPC method string for this call.
    pub fn method(&self) -> &'static str {
        match self {
            HostCall::Activate(_) => "activate",
            HostCall::CallTool(_) => "call_tool",
            HostCall::InspectExchange(_) => "inspect_exchange",
            HostCall::RunCheck(_) => "run_check",
        }
    }

    /// Wrap this call in a [`Request`] envelope with the given id.
    pub fn into_request(self, id: u64) -> Request {
        let method = self.method();
        // Adjacently-tagged: this serialises to `{"method":..,"params":..}`.
        let mut tagged = serde_json::to_value(&self).unwrap_or(Value::Null);
        let params = tagged
            .get_mut("params")
            .map(Value::take)
            .unwrap_or(Value::Null);
        Request::new(id, method, params)
    }
}

/// A guest → host call.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum GuestCall {
    RegisterTool(RegisterToolParams),
    RegisterCheck(RegisterCheckParams),
    AddFinding(AddFindingParams),
    Send(SendParams),
    CallTool(CallToolParams),
}

impl GuestCall {
    /// Reconstruct a typed call from an envelope's `method` + `params`.
    pub fn from_method(method: &str, params: Value) -> Result<Self, serde_json::Error> {
        serde_json::from_value(serde_json::json!({ "method": method, "params": params }))
    }

    /// The JSON-RPC method string for this call.
    pub fn method(&self) -> &'static str {
        match self {
            GuestCall::RegisterTool(_) => "register_tool",
            GuestCall::RegisterCheck(_) => "register_check",
            GuestCall::AddFinding(_) => "add_finding",
            GuestCall::Send(_) => "send",
            GuestCall::CallTool(_) => "call_tool",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_call_round_trips_through_envelope() {
        let call = HostCall::CallTool(CallToolParams {
            name: "echo.reverse".into(),
            args: serde_json::json!({ "input": "abc" }),
        });
        let req = call.into_request(7);
        assert_eq!(req.method, "call_tool");
        assert_eq!(req.id, Some(7));
        assert_eq!(req.params["name"], "echo.reverse");
    }

    #[test]
    fn guest_call_parses_from_method() {
        let parsed = GuestCall::from_method(
            "register_tool",
            serde_json::json!({ "name": "t", "tier": "medium" }),
        )
        .expect("parse");
        match parsed {
            GuestCall::RegisterTool(p) => {
                assert_eq!(p.name, "t");
                assert_eq!(p.tier, ToolTier::Medium);
            }
            _ => panic!("wrong variant"),
        }
    }
}
