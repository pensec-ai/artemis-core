//! `clickbandit.generate` — build a clickjacking proof-of-concept page that
//! frames a target and overlays bait.
//!
//! Thin bus wrapper over [`artemis_poc_gen::clickbandit_poc`]. Pure: no I/O,
//! no egress — it only emits inert HTML the operator hosts themselves. Low
//! tier.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_poc_gen::{clickbandit_poc, ClickbanditOpts};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClickbanditGenerateArgs {
    /// The URL to frame and demonstrate clickjacking against.
    pub target_url: String,
    /// Bait text shown over the framed target. Defaults to a generic lure.
    #[serde(default)]
    pub bait_text: Option<String>,
    /// Iframe opacity (0.0 transparent … 1.0 opaque). Defaults to 0.1 for a
    /// visible demo; real attacks use ~0.0. Clamped to [0, 1].
    #[serde(default)]
    pub opacity: Option<f32>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ClickbanditGenerateOut {
    /// The self-contained PoC HTML.
    pub html: String,
}

pub struct ClickbanditGenerate;

#[async_trait]
impl ToolHandler<AppDeps> for ClickbanditGenerate {
    fn name(&self) -> &'static str {
        "clickbandit.generate"
    }
    fn description(&self) -> &'static str {
        "Generate a standalone clickjacking proof-of-concept (HTML) that frames a target URL and overlays bait."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ClickbanditGenerateArgs;
    type Output = ClickbanditGenerateOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let defaults = ClickbanditOpts::default();
        let opts = ClickbanditOpts {
            bait_text: args.bait_text.unwrap_or(defaults.bait_text),
            opacity: args.opacity.unwrap_or(defaults.opacity),
        };
        let html = clickbandit_poc(&args.target_url, &opts);
        Ok(ClickbanditGenerateOut { html })
    }
}
