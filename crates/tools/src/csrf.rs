//! `csrf.generate_poc` — build an auto-submitting CSRF proof-of-concept from a
//! captured state-changing request.
//!
//! Thin bus wrapper over [`artemis_poc_gen::csrf_poc`]. Pure: no I/O, no
//! egress — it only transforms a request description into inert HTML the
//! operator hosts themselves. Low tier.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_poc_gen::{csrf_poc, CsrfInput};
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

// Strict: a body passed under another name would silently give an empty PoC.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CsrfGenerateArgs {
    /// HTTP method of the captured request (e.g. `POST`, `PUT`).
    pub method: String,
    /// Absolute URL the request targets.
    pub url: String,
    /// Request headers as `[name, value]` pairs. The `Content-Type` here
    /// decides the Form-vs-Fetch strategy.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Request body, base64-encoded (standard alphabet). Omit for an empty
    /// body (e.g. a GET).
    #[serde(default)]
    pub body_b64: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CsrfGenerateOut {
    /// The self-contained PoC HTML.
    pub html: String,
    /// Which strategy was chosen: `form`, `fetch`, or `get`.
    pub strategy: String,
    /// A caveat to surface (e.g. CORS may block a fetch PoC); empty if none.
    pub note: String,
}

pub struct CsrfGeneratePoc;

#[async_trait]
impl ToolHandler<AppDeps> for CsrfGeneratePoc {
    fn name(&self) -> &'static str {
        "csrf.generate_poc"
    }
    fn description(&self) -> &'static str {
        "Generate an auto-submitting CSRF proof-of-concept (HTML) from a captured state-changing request."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = CsrfGenerateArgs;
    type Output = CsrfGenerateOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let body = match &args.body_b64 {
            Some(b64) => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|e| {
                        ToolError::internal(format!("csrf.generate_poc: invalid body_b64: {e}"))
                    })?;
                Bytes::from(bytes)
            }
            None => Bytes::new(),
        };
        let input = CsrfInput {
            method: args.method,
            url: args.url,
            headers: args.headers,
            body,
        };
        let poc = csrf_poc(&input);
        Ok(CsrfGenerateOut {
            html: poc.html,
            strategy: poc.strategy.as_str().to_string(),
            note: poc.note,
        })
    }
}
