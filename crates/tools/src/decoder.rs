//! `decoder.transform` — single-op encode/decode/hash transform.
//!
//! One op per call (e.g. "base64-decode this header value", "SHA-256 this
//! blob"); chaining is done by calling the tool N times.

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use artemis_decoder::{run_one, Direction};
use async_trait::async_trait;
use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::deps::AppDeps;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DecoderTransformArgs {
    /// Input bytes, base64-encoded.
    pub input_b64: String,
    /// Op id — one of the names returned by the registry (`base64`, `url`,
    /// `hex`, `gzip`, `brotli`, `jwt`, `html`, `sha1`, `sha256`, `md5`,
    /// `hmac_sha256`, …). See `artemis-decoder::list_ops` for the full list.
    pub op: String,
    /// `"encode"` or `"decode"`.
    pub direction: String,
    /// Op-specific args (e.g. `{"key":"..."}` for HMAC). Values are strings.
    #[serde(default)]
    pub op_args: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct DecoderTransformOut {
    /// Transformed bytes, base64-encoded.
    pub output_b64: String,
    /// Convenience: if the output is valid UTF-8, also surface it as a
    /// plain string so a harness doesn't need to decode base64 just to
    /// print it. `None` when it isn't UTF-8.
    pub output_text: Option<String>,
}

pub struct DecoderTransform;

#[async_trait]
impl ToolHandler<AppDeps> for DecoderTransform {
    fn name(&self) -> &'static str {
        "decoder.transform"
    }
    fn description(&self) -> &'static str {
        "Encode/decode/hash a byte buffer with one op. See artemis-decoder for the registry of op ids."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = DecoderTransformArgs;
    type Output = DecoderTransformOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let input = b64
            .decode(args.input_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("input_b64 decode: {e}")))?;
        let dir = match args.direction.as_str() {
            "encode" => Direction::Encode,
            "decode" => Direction::Decode,
            other => return Err(ToolError::internal(format!("bad direction: {other}"))),
        };
        let out = run_one(&args.op, &input, dir, &args.op_args)
            .map_err(|e| ToolError::internal(format!("op failed: {e}")))?;
        let output_text = std::str::from_utf8(&out).ok().map(|s| s.to_string());
        Ok(DecoderTransformOut {
            output_b64: b64.encode(&out),
            output_text,
        })
    }
}

// ---------------------------------------------------------------------------
// decoder.smart — magic/auto-detect decode (mirror decoder_smart)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DecoderSmartArgs {
    /// Input bytes, base64-encoded.
    pub input_b64: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct DecoderSmartOut {
    /// The `SmartResult` (detected encodings + decoded candidates), as JSON.
    pub result: serde_json::Value,
}

pub struct DecoderSmart;

#[async_trait]
impl ToolHandler<AppDeps> for DecoderSmart {
    fn name(&self) -> &'static str {
        "decoder.smart"
    }
    fn description(&self) -> &'static str {
        "Auto-detect encodings in a buffer (base64/url/hex/jwt/…) and return the decoded candidates."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = DecoderSmartArgs;
    type Output = DecoderSmartOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let input = b64
            .decode(args.input_b64.as_bytes())
            .map_err(|e| ToolError::internal(format!("input_b64 decode: {e}")))?;
        let result = artemis_decoder::smart_decode(&input);
        Ok(DecoderSmartOut {
            result: serde_json::to_value(result)
                .map_err(|e| ToolError::internal(format!("serialise smart result: {e}")))?,
        })
    }
}

// ---------------------------------------------------------------------------
// decoder.list_ops — registry of decode/encode/hash ops (mirror decoder_list_ops)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DecoderListOpsArgs {}

#[derive(Debug, Serialize, JsonSchema)]
pub struct DecoderListOpsOut {
    /// Each op's static info (`id`, `directions`, args…), as JSON objects.
    pub ops: Vec<serde_json::Value>,
}

pub struct DecoderListOps;

#[async_trait]
impl ToolHandler<AppDeps> for DecoderListOps {
    fn name(&self) -> &'static str {
        "decoder.list_ops"
    }
    fn description(&self) -> &'static str {
        "List the decoder operations available to decoder.transform, with their ids and argument shapes."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = DecoderListOpsArgs;
    type Output = DecoderListOpsOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        _args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let ops = artemis_decoder::list_ops()
            .iter()
            .map(|o| serde_json::to_value(o).unwrap_or(serde_json::Value::Null))
            .collect();
        Ok(DecoderListOpsOut { ops })
    }
}
