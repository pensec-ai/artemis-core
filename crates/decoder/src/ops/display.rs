use crate::op::{Args, DecoderOp, Direction, Directions, OpError};
use std::fmt::Write as _;

/// xxd-style hex dump with 16 bytes per row.
pub struct AsciiHexOp;
impl DecoderOp for AsciiHexOp {
    fn id(&self) -> &'static str {
        "ascii-hex"
    }
    fn name(&self) -> &'static str {
        "ASCII hex dump"
    }
    fn group(&self) -> &'static str {
        "display"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        if !matches!(dir, Direction::Encode) {
            return Err(OpError::UnsupportedDirection {
                op: "ascii-hex".into(),
                direction: dir,
            });
        }
        let mut out = String::with_capacity(input.len() * 4);
        for (offset, chunk) in input.chunks(16).enumerate() {
            let _ = write!(&mut out, "{:08x}  ", offset * 16);
            for (i, b) in chunk.iter().enumerate() {
                let _ = write!(&mut out, "{:02x} ", b);
                if i == 7 {
                    out.push(' ');
                }
            }
            for i in chunk.len()..16 {
                out.push_str("   ");
                if i == 7 {
                    out.push(' ');
                }
            }
            out.push(' ');
            for &b in chunk {
                out.push(if (0x20..0x7F).contains(&b) {
                    b as char
                } else {
                    '.'
                });
            }
            out.push('\n');
        }
        Ok(out.into_bytes())
    }
}

pub struct BinaryOp;
impl DecoderOp for BinaryOp {
    fn id(&self) -> &'static str {
        "binary"
    }
    fn name(&self) -> &'static str {
        "Binary (per-byte)"
    }
    fn group(&self) -> &'static str {
        "display"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        if !matches!(dir, Direction::Encode) {
            return Err(OpError::UnsupportedDirection {
                op: "binary".into(),
                direction: dir,
            });
        }
        let parts: Vec<String> = input.iter().map(|b| format!("{:08b}", b)).collect();
        Ok(parts.join(" ").into_bytes())
    }
}

pub struct OctalOp;
impl DecoderOp for OctalOp {
    fn id(&self) -> &'static str {
        "octal"
    }
    fn name(&self) -> &'static str {
        "Octal (per-byte)"
    }
    fn group(&self) -> &'static str {
        "display"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        if !matches!(dir, Direction::Encode) {
            return Err(OpError::UnsupportedDirection {
                op: "octal".into(),
                direction: dir,
            });
        }
        let parts: Vec<String> = input.iter().map(|b| format!("{:03o}", b)).collect();
        Ok(parts.join(" ").into_bytes())
    }
}

pub struct DecimalOp;
impl DecoderOp for DecimalOp {
    fn id(&self) -> &'static str {
        "decimal"
    }
    fn name(&self) -> &'static str {
        "Decimal (per-byte)"
    }
    fn group(&self) -> &'static str {
        "display"
    }
    fn directions(&self) -> Directions {
        Directions::EncodeOnly
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        if !matches!(dir, Direction::Encode) {
            return Err(OpError::UnsupportedDirection {
                op: "decimal".into(),
                direction: dir,
            });
        }
        let parts: Vec<String> = input.iter().map(|b| format!("{}", b)).collect();
        Ok(parts.join(" ").into_bytes())
    }
}
