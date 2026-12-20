//! MITM HTTP/HTTPS proxy.

mod connect;
mod exchange;
pub mod h2_bridge;
mod http1;
mod interceptor;
mod listener;
pub mod rewrite;
mod transfer;
mod transfer_h2;
pub mod transfer_ws;
mod upstream;

pub use interceptor::{
    prepare_edit, InterceptDecision, InterceptRule, InterceptRuleAction, InterceptedRequestBody,
    InterceptedRequestSummary, Interceptor, PendingWsFrameSummary, ResolveError, RuleDirection,
    WsDecision,
};
pub use listener::{ProxyConfig, ProxyHandle, ProxyServer};
pub use rewrite::{
    apply_request as rewrite_apply_request, apply_response as rewrite_apply_response, compile,
    CompileError, CompiledRewriteSet, MatchType, RewriteApplication, RewriteCtx, RewriteDirection,
    RewriteRule, RewriteTarget, SharedRules,
};
