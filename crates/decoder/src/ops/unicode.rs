use crate::op::{Args, DecoderOp, Direction, Directions, OpError};

/// `\u00XX` style hex escapes for non-ASCII / non-printable code units.
pub struct UnicodeEscapeOp;
impl DecoderOp for UnicodeEscapeOp {
    fn id(&self) -> &'static str {
        "unicode-escape"
    }
    fn name(&self) -> &'static str {
        "Unicode escape (\\uXXXX)"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => {
                let s = std::str::from_utf8(input).map_err(|e| OpError::BadInput {
                    op: "unicode-escape",
                    message: format!("non-utf8 input: {e}"),
                })?;
                let mut out = String::with_capacity(s.len());
                for c in s.chars() {
                    let cp = c as u32;
                    if c.is_ascii() && !c.is_ascii_control() {
                        out.push(c);
                    } else if cp <= 0xFFFF {
                        out.push_str(&format!("\\u{:04X}", cp));
                    } else {
                        // surrogate pair
                        let v = cp - 0x10000;
                        let hi = 0xD800 + (v >> 10);
                        let lo = 0xDC00 + (v & 0x3FF);
                        out.push_str(&format!("\\u{:04X}\\u{:04X}", hi, lo));
                    }
                }
                Ok(out.into_bytes())
            }
            Direction::Decode => {
                let s = std::str::from_utf8(input).map_err(|e| OpError::BadInput {
                    op: "unicode-escape",
                    message: format!("non-utf8 input: {e}"),
                })?;
                let bytes = s.as_bytes();
                let mut out = String::with_capacity(bytes.len());
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'\\'
                        && i + 5 < bytes.len()
                        && (bytes[i + 1] == b'u' || bytes[i + 1] == b'U')
                    {
                        let hex_str = std::str::from_utf8(&bytes[i + 2..i + 6]).map_err(|_| {
                            OpError::DecodeFailure {
                                op: "unicode-escape",
                                message: "non-ascii in \\u escape".into(),
                            }
                        })?;
                        let cp = u32::from_str_radix(hex_str, 16).map_err(|_| {
                            OpError::DecodeFailure {
                                op: "unicode-escape",
                                message: format!("bad hex {hex_str}"),
                            }
                        })?;
                        i += 6;
                        // Handle surrogate pair.
                        if (0xD800..=0xDBFF).contains(&cp)
                            && i + 5 < bytes.len()
                            && bytes[i] == b'\\'
                            && (bytes[i + 1] == b'u' || bytes[i + 1] == b'U')
                        {
                            let hex_str2 = std::str::from_utf8(&bytes[i + 2..i + 6]).unwrap_or("");
                            if let Ok(lo) = u32::from_str_radix(hex_str2, 16) {
                                if (0xDC00..=0xDFFF).contains(&lo) {
                                    let real = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                    if let Some(c) = char::from_u32(real) {
                                        out.push(c);
                                    }
                                    i += 6;
                                    continue;
                                }
                            }
                        }
                        if let Some(c) = char::from_u32(cp) {
                            out.push(c);
                        } else {
                            out.push_str(&format!("\\u{:04X}", cp));
                        }
                    } else {
                        out.push(bytes[i] as char);
                        i += 1;
                    }
                }
                Ok(out.into_bytes())
            }
        }
    }
}
