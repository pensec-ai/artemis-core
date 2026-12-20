use crate::op::{Args, DecoderOp, Direction, Directions, OpError};
use sha2::Digest as _;

fn one_way(op: &'static str, dir: Direction) -> Result<(), OpError> {
    if !matches!(dir, Direction::Encode) {
        return Err(OpError::UnsupportedDirection {
            op: op.into(),
            direction: dir,
        });
    }
    Ok(())
}

pub struct Md5Op;
impl DecoderOp for Md5Op {
    fn id(&self) -> &'static str {
        "md5"
    }
    fn name(&self) -> &'static str {
        "MD5"
    }
    fn group(&self) -> &'static str {
        "hash"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        one_way("md5", dir)?;
        let d = md5::Md5::digest(input);
        Ok(hex::encode(d).into_bytes())
    }
}

pub struct Sha1Op;
impl DecoderOp for Sha1Op {
    fn id(&self) -> &'static str {
        "sha1"
    }
    fn name(&self) -> &'static str {
        "SHA-1"
    }
    fn group(&self) -> &'static str {
        "hash"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        one_way("sha1", dir)?;
        let d = sha1::Sha1::digest(input);
        Ok(hex::encode(d).into_bytes())
    }
}

pub struct Sha256Op;
impl DecoderOp for Sha256Op {
    fn id(&self) -> &'static str {
        "sha256"
    }
    fn name(&self) -> &'static str {
        "SHA-256"
    }
    fn group(&self) -> &'static str {
        "hash"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        one_way("sha256", dir)?;
        let d = sha2::Sha256::digest(input);
        Ok(hex::encode(d).into_bytes())
    }
}

pub struct Sha384Op;
impl DecoderOp for Sha384Op {
    fn id(&self) -> &'static str {
        "sha384"
    }
    fn name(&self) -> &'static str {
        "SHA-384"
    }
    fn group(&self) -> &'static str {
        "hash"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        one_way("sha384", dir)?;
        let d = sha2::Sha384::digest(input);
        Ok(hex::encode(d).into_bytes())
    }
}

pub struct Sha512Op;
impl DecoderOp for Sha512Op {
    fn id(&self) -> &'static str {
        "sha512"
    }
    fn name(&self) -> &'static str {
        "SHA-512"
    }
    fn group(&self) -> &'static str {
        "hash"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        one_way("sha512", dir)?;
        let d = sha2::Sha512::digest(input);
        Ok(hex::encode(d).into_bytes())
    }
}

pub struct Blake3Op;
impl DecoderOp for Blake3Op {
    fn id(&self) -> &'static str {
        "blake3"
    }
    fn name(&self) -> &'static str {
        "BLAKE3"
    }
    fn group(&self) -> &'static str {
        "hash"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        one_way("blake3", dir)?;
        Ok(blake3::hash(input).to_hex().as_bytes().to_vec())
    }
}
