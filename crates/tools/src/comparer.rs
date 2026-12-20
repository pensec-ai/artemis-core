//! `comparer.diff` — byte / line / word / HTTP-aware diff of two buffers.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_comparer::{diff, ChangeTag, Granularity};
use async_trait::async_trait;
use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ComparerDiffArgs {
    pub left_b64: String,
    pub right_b64: String,
    /// `"byte"`, `"line"`, `"word"`, or `"http_token"`. Default `"line"`.
    #[serde(default)]
    pub granularity: Option<String>,
}

/// One contiguous diff span, projected into both input coordinate spaces.
#[derive(Debug, Serialize, JsonSchema)]
pub struct DiffSpanIO {
    pub tag: String, // "equal" | "insert" | "delete" | "replace"
    pub left: Option<[u64; 2]>,
    pub right: Option<[u64; 2]>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ComparerDiffOut {
    pub granularity: String,
    pub spans: Vec<DiffSpanIO>,
    /// Count of inserted units (bytes / lines / words / tokens depending on
    /// granularity).
    pub added: u64,
    pub removed: u64,
    /// Similarity ratio in [0, 1].
    pub similarity: f32,
    pub equal_runs: u64,
}

pub struct ComparerDiff;

#[async_trait]
impl ToolHandler<AppDeps> for ComparerDiff {
    fn name(&self) -> &'static str {
        "comparer.diff"
    }
    fn description(&self) -> &'static str {
        "Diff two byte buffers at byte / line / word / HTTP-token granularity. Returns spans back-projected into both inputs."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = ComparerDiffArgs;
    type Output = ComparerDiffOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let left = b64
            .decode(args.left_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("left_b64: {e}")))?;
        let right = b64
            .decode(args.right_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("right_b64: {e}")))?;

        let granularity = match args.granularity.as_deref().unwrap_or("line") {
            "byte" => Granularity::Byte,
            "line" => Granularity::Line,
            "word" => Granularity::Word,
            "http_token" => Granularity::HttpToken,
            other => return Err(ToolError::internal(format!("bad granularity: {other}"))),
        };

        let result = diff(&left, &right, granularity);
        let spans = result
            .spans
            .iter()
            .map(|s| DiffSpanIO {
                tag: tag_str(s.tag).to_string(),
                left: s.left.as_ref().map(|r| [r.start as u64, r.end as u64]),
                right: s.right.as_ref().map(|r| [r.start as u64, r.end as u64]),
            })
            .collect();

        Ok(ComparerDiffOut {
            granularity: args.granularity.unwrap_or_else(|| "line".to_string()),
            spans,
            added: result.stats.added as u64,
            removed: result.stats.removed as u64,
            similarity: result.stats.similarity,
            equal_runs: result.stats.equal_runs as u64,
        })
    }
}

fn tag_str(t: ChangeTag) -> &'static str {
    match t {
        ChangeTag::Equal => "equal",
        ChangeTag::Insert => "insert",
        ChangeTag::Delete => "delete",
        ChangeTag::Replace => "replace",
    }
}
