use crate::op::{Args, DecoderOp, Direction, Directions, OpError};
use percent_encoding::{percent_decode, utf8_percent_encode, AsciiSet, CONTROLS};

const URL_QS_RESERVED: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'&')
    .add(b'=')
    .add(b'+');

pub struct UrlOp;
impl DecoderOp for UrlOp {
    fn id(&self) -> &'static str {
        "url"
    }
    fn name(&self) -> &'static str {
        "URL"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Decode => Ok(percent_decode(input).collect()),
            Direction::Encode => {
                let s = std::str::from_utf8(input).map_err(|e| OpError::BadInput {
                    op: "url",
                    message: format!("non-utf8 input: {e}"),
                })?;
                Ok(utf8_percent_encode(s, URL_QS_RESERVED)
                    .to_string()
                    .into_bytes())
            }
        }
    }
}

/// `+` for space, used in `application/x-www-form-urlencoded` query strings.
pub struct UrlPlusOp;
impl DecoderOp for UrlPlusOp {
    fn id(&self) -> &'static str {
        "url+"
    }
    fn name(&self) -> &'static str {
        "URL (+)"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Decode => {
                let mut swapped = Vec::with_capacity(input.len());
                for &b in input {
                    swapped.push(if b == b'+' { b' ' } else { b });
                }
                Ok(percent_decode(&swapped).collect())
            }
            Direction::Encode => {
                let s = std::str::from_utf8(input).map_err(|e| OpError::BadInput {
                    op: "url+",
                    message: format!("non-utf8 input: {e}"),
                })?;
                let encoded = utf8_percent_encode(s, URL_QS_RESERVED).to_string();
                Ok(encoded.replace("%20", "+").into_bytes())
            }
        }
    }
}
