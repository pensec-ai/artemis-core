use crate::op::{Args, DecoderOp, Direction, Directions, OpError};

pub struct HtmlEntitiesOp;
impl DecoderOp for HtmlEntitiesOp {
    fn id(&self) -> &'static str {
        "html-entities"
    }
    fn name(&self) -> &'static str {
        "HTML entities"
    }
    fn group(&self) -> &'static str {
        "encoding"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        let s = std::str::from_utf8(input).map_err(|e| OpError::BadInput {
            op: "html-entities",
            message: format!("non-utf8 input: {e}"),
        })?;
        match dir {
            Direction::Encode => Ok(html_escape::encode_text(s).into_owned().into_bytes()),
            Direction::Decode => Ok(html_escape::decode_html_entities(s)
                .into_owned()
                .into_bytes()),
        }
    }
}
