use crate::op::{require_arg, ArgKind, ArgSpec, Args, DecoderOp, Direction, Directions, OpError};
use hmac::{Hmac, Mac};

const KEY_ARG: &[ArgSpec] = &[ArgSpec {
    name: "key",
    label: "Key",
    kind: ArgKind::Text,
    default: Some(""),
}];

fn check_dir(op: &'static str, dir: Direction) -> Result<(), OpError> {
    if !matches!(dir, Direction::Encode) {
        return Err(OpError::UnsupportedDirection {
            op: op.into(),
            direction: dir,
        });
    }
    Ok(())
}

pub struct HmacSha1Op;
impl DecoderOp for HmacSha1Op {
    fn id(&self) -> &'static str {
        "hmac-sha1"
    }
    fn name(&self) -> &'static str {
        "HMAC-SHA-1"
    }
    fn group(&self) -> &'static str {
        "hmac"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn args(&self) -> &'static [ArgSpec] {
        KEY_ARG
    }
    fn apply(&self, input: &[u8], dir: Direction, args: &Args) -> Result<Vec<u8>, OpError> {
        check_dir("hmac-sha1", dir)?;
        let key = require_arg(args, "key")?;
        let mut mac =
            Hmac::<sha1::Sha1>::new_from_slice(key.as_bytes()).map_err(|e| OpError::BadInput {
                op: "hmac-sha1",
                message: e.to_string(),
            })?;
        mac.update(input);
        Ok(hex::encode(mac.finalize().into_bytes()).into_bytes())
    }
}

pub struct HmacSha256Op;
impl DecoderOp for HmacSha256Op {
    fn id(&self) -> &'static str {
        "hmac-sha256"
    }
    fn name(&self) -> &'static str {
        "HMAC-SHA-256"
    }
    fn group(&self) -> &'static str {
        "hmac"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn args(&self) -> &'static [ArgSpec] {
        KEY_ARG
    }
    fn apply(&self, input: &[u8], dir: Direction, args: &Args) -> Result<Vec<u8>, OpError> {
        check_dir("hmac-sha256", dir)?;
        let key = require_arg(args, "key")?;
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).map_err(|e| {
            OpError::BadInput {
                op: "hmac-sha256",
                message: e.to_string(),
            }
        })?;
        mac.update(input);
        Ok(hex::encode(mac.finalize().into_bytes()).into_bytes())
    }
}

pub struct HmacSha512Op;
impl DecoderOp for HmacSha512Op {
    fn id(&self) -> &'static str {
        "hmac-sha512"
    }
    fn name(&self) -> &'static str {
        "HMAC-SHA-512"
    }
    fn group(&self) -> &'static str {
        "hmac"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn args(&self) -> &'static [ArgSpec] {
        KEY_ARG
    }
    fn apply(&self, input: &[u8], dir: Direction, args: &Args) -> Result<Vec<u8>, OpError> {
        check_dir("hmac-sha512", dir)?;
        let key = require_arg(args, "key")?;
        let mut mac = Hmac::<sha2::Sha512>::new_from_slice(key.as_bytes()).map_err(|e| {
            OpError::BadInput {
                op: "hmac-sha512",
                message: e.to_string(),
            }
        })?;
        mac.update(input);
        Ok(hex::encode(mac.finalize().into_bytes()).into_bytes())
    }
}
