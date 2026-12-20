use crate::op::{Args, DecoderOp, Direction, Directions, OpError};
use base64::engine::{general_purpose, Engine};

/// Decode-only: split `header.payload.signature`, base64url-decode the first
/// two parts, and return them as `{ "header": ..., "payload": ... }` JSON. We
/// do not verify the signature — that requires the original key material.
pub struct JwtOp;
impl DecoderOp for JwtOp {
    fn id(&self) -> &'static str {
        "jwt"
    }
    fn name(&self) -> &'static str {
        "JWT"
    }
    fn group(&self) -> &'static str {
        "structured"
    }
    fn directions(&self) -> Directions {
        Directions::DecodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        if !matches!(dir, Direction::Decode) {
            return Err(OpError::UnsupportedDirection {
                op: "jwt".into(),
                direction: dir,
            });
        }
        let s = std::str::from_utf8(input)
            .map_err(|e| OpError::BadInput {
                op: "jwt",
                message: e.to_string(),
            })?
            .trim();
        let mut parts = s.split('.');
        let h = parts.next().ok_or(OpError::BadInput {
            op: "jwt",
            message: "no header".into(),
        })?;
        let p = parts.next().ok_or(OpError::BadInput {
            op: "jwt",
            message: "no payload".into(),
        })?;
        let sig = parts.next().unwrap_or("");
        let header_bytes = general_purpose::URL_SAFE_NO_PAD
            .decode(h)
            .or_else(|_| general_purpose::URL_SAFE.decode(h))
            .map_err(|e| OpError::DecodeFailure {
                op: "jwt",
                message: e.to_string(),
            })?;
        let payload_bytes = general_purpose::URL_SAFE_NO_PAD
            .decode(p)
            .or_else(|_| general_purpose::URL_SAFE.decode(p))
            .map_err(|e| OpError::DecodeFailure {
                op: "jwt",
                message: e.to_string(),
            })?;
        let header_json: serde_json::Value =
            serde_json::from_slice(&header_bytes).unwrap_or_else(|_| {
                serde_json::Value::String(String::from_utf8_lossy(&header_bytes).to_string())
            });
        let payload_json: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .unwrap_or_else(|_| {
                serde_json::Value::String(String::from_utf8_lossy(&payload_bytes).to_string())
            });
        let combined = serde_json::json!({
            "header": header_json,
            "payload": payload_json,
            "signature": sig,
        });
        serde_json::to_vec_pretty(&combined).map_err(|e| OpError::DecodeFailure {
            op: "jwt",
            message: e.to_string(),
        })
    }
}
