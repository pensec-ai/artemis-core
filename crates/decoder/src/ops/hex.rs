use crate::op::{Args, DecoderOp, Direction, Directions, OpError};

pub struct HexOp;
impl DecoderOp for HexOp {
    fn id(&self) -> &'static str {
        "hex"
    }
    fn name(&self) -> &'static str {
        "Hex"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => Ok(hex::encode(input).into_bytes()),
            Direction::Decode => {
                let trimmed: Vec<u8> = input
                    .iter()
                    .copied()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                hex::decode(&trimmed).map_err(|e| OpError::DecodeFailure {
                    op: "hex",
                    message: e.to_string(),
                })
            }
        }
    }
}

pub struct HexUpperOp;
impl DecoderOp for HexUpperOp {
    fn id(&self) -> &'static str {
        "hex-upper"
    }
    fn name(&self) -> &'static str {
        "Hex (UPPER)"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => Ok(hex::encode_upper(input).into_bytes()),
            Direction::Decode => {
                let trimmed: Vec<u8> = input
                    .iter()
                    .copied()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                hex::decode(&trimmed).map_err(|e| OpError::DecodeFailure {
                    op: "hex-upper",
                    message: e.to_string(),
                })
            }
        }
    }
}
