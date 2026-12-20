//! Stable, guest-facing API types for the Artemis plugin host, shared verbatim
//! between the host and plugin SDKs: manifest types and the JSON-RPC 2.0 wire
//! protocol. All validation and transport logic lives in `artemis-plugins-host`.

pub mod manifest;
pub mod rpc;

pub use manifest::{Capabilities, Egress, Limits, Manifest, PluginTier};
pub use rpc::{
    ActivateParams, ActiveTarget, AddFindingParams, CallToolParams, CheckKind, GuestCall, HostCall,
    InspectExchangeParams, RegisterCheckParams, RegisterToolParams, Request, Response, RpcError,
    RunCheckParams, SendParams, ToolTier, API_VERSION, ERR_BAD_REQUEST, ERR_CAPABILITY_DENIED,
    ERR_HOST_FAILURE, JSONRPC_VERSION,
};
