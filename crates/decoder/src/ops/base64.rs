use crate::op::{Args, DecoderOp, Direction, Directions, OpError};
use base64::engine::{general_purpose, Engine};

pub struct Base64Op;
impl DecoderOp for Base64Op {
    fn id(&self) -> &'static str {
        "base64"
    }
    fn name(&self) -> &'static str {
        "Base64"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => Ok(general_purpose::STANDARD.encode(input).into_bytes()),
            Direction::Decode => {
                // Trim whitespace so users can paste pretty-printed b64.
                let trimmed: Vec<u8> = input
                    .iter()
                    .copied()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                general_purpose::STANDARD
                    .decode(&trimmed)
                    .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&trimmed))
                    .or_else(|_| general_purpose::URL_SAFE.decode(&trimmed))
                    .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&trimmed))
                    .map_err(|e| OpError::DecodeFailure {
                        op: "base64",
                        message: e.to_string(),
                    })
            }
        }
    }
}

pub struct Base64UrlOp;
impl DecoderOp for Base64UrlOp {
    fn id(&self) -> &'static str {
        "base64-url"
    }
    fn name(&self) -> &'static str {
        "Base64 (URL)"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => Ok(general_purpose::URL_SAFE.encode(input).into_bytes()),
            Direction::Decode => {
                let trimmed: Vec<u8> = input
                    .iter()
                    .copied()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                general_purpose::URL_SAFE
                    .decode(&trimmed)
                    .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&trimmed))
                    .map_err(|e| OpError::DecodeFailure {
                        op: "base64-url",
                        message: e.to_string(),
                    })
            }
        }
    }
}

pub struct Base64NoPadOp;
impl DecoderOp for Base64NoPadOp {
    fn id(&self) -> &'static str {
        "base64-nopad"
    }
    fn name(&self) -> &'static str {
        "Base64 (no pad)"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => Ok(general_purpose::STANDARD_NO_PAD.encode(input).into_bytes()),
            Direction::Decode => {
                let trimmed: Vec<u8> = input
                    .iter()
                    .copied()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                general_purpose::STANDARD_NO_PAD
                    .decode(&trimmed)
                    .or_else(|_| general_purpose::STANDARD.decode(&trimmed))
                    .map_err(|e| OpError::DecodeFailure {
                        op: "base64-nopad",
                        message: e.to_string(),
                    })
            }
        }
    }
}
