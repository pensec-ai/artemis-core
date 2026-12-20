//! `DecoderOp` trait and supporting types.
//!
//! Each operation transforms a byte sequence in one direction (encode or
//! decode). Some are one-way (hashes, HMAC, hexdumps); these declare
//! `Directions::EncodeOnly`. The op registry is constructed eagerly at first
//! call; we don't use `inventory` here because the workspace already keeps
//! the op list small and explicit, and inventory adds a build-time wrinkle
//! we don't need.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Whether the op runs as encode, decode, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Directions {
    EncodeOnly,
    DecodeOnly,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Encode,
    Decode,
}

/// Argument metadata for ops that take a key (HMAC) or knob (hex case).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArgSpec {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: ArgKind,
    pub default: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgKind {
    Text,
    Bytes,
    Choice,
}

/// Run-time arguments. All values are strings (bytes are treated as UTF-8 if
/// possible; the few binary keys we use just round-trip).
pub type Args = BTreeMap<String, String>;

#[derive(Debug, thiserror::Error)]
pub enum OpError {
    #[error("operation '{0}' is unknown")]
    UnknownOp(String),
    #[error("operation '{op}' does not support direction {direction:?}")]
    UnsupportedDirection { op: String, direction: Direction },
    #[error("missing required argument '{0}'")]
    MissingArg(&'static str),
    #[error("input is not valid for {op}: {message}")]
    BadInput { op: &'static str, message: String },
    #[error("decode failure in {op}: {message}")]
    DecodeFailure { op: &'static str, message: String },
}

/// Static information about an op for the UI op picker.
#[derive(Debug, Clone, Serialize)]
pub struct OpInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub directions: Directions,
    pub args: &'static [ArgSpec],
    pub group: &'static str,
}

pub trait DecoderOp: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn group(&self) -> &'static str;
    fn directions(&self) -> Directions;
    fn args(&self) -> &'static [ArgSpec] {
        &[]
    }
    fn apply(&self, input: &[u8], dir: Direction, args: &Args) -> Result<Vec<u8>, OpError>;

    fn info(&self) -> OpInfo {
        OpInfo {
            id: self.id(),
            name: self.name(),
            directions: self.directions(),
            args: self.args(),
            group: self.group(),
        }
    }
}

pub fn require_arg<'a>(args: &'a Args, name: &'static str) -> Result<&'a str, OpError> {
    args.get(name)
        .map(|s| s.as_str())
        .ok_or(OpError::MissingArg(name))
}
