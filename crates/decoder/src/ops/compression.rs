use crate::op::{Args, DecoderOp, Direction, Directions, OpError};
use std::io::{Read, Write};

pub struct GzipOp;
impl DecoderOp for GzipOp {
    fn id(&self) -> &'static str {
        "gzip"
    }
    fn name(&self) -> &'static str {
        "gzip"
    }
    fn group(&self) -> &'static str {
        "compression"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => {
                let mut e =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(input).map_err(|e| OpError::DecodeFailure {
                    op: "gzip",
                    message: e.to_string(),
                })?;
                e.finish().map_err(|e| OpError::DecodeFailure {
                    op: "gzip",
                    message: e.to_string(),
                })
            }
            Direction::Decode => {
                let mut d = flate2::read::GzDecoder::new(input);
                let mut out = Vec::with_capacity(input.len() * 2);
                d.read_to_end(&mut out)
                    .map_err(|e| OpError::DecodeFailure {
                        op: "gzip",
                        message: e.to_string(),
                    })?;
                Ok(out)
            }
        }
    }
}

pub struct DeflateOp;
impl DecoderOp for DeflateOp {
    fn id(&self) -> &'static str {
        "deflate"
    }
    fn name(&self) -> &'static str {
        "deflate"
    }
    fn group(&self) -> &'static str {
        "compression"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => {
                let mut e =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(input).map_err(|e| OpError::DecodeFailure {
                    op: "deflate",
                    message: e.to_string(),
                })?;
                e.finish().map_err(|e| OpError::DecodeFailure {
                    op: "deflate",
                    message: e.to_string(),
                })
            }
            Direction::Decode => {
                let mut d = flate2::read::DeflateDecoder::new(input);
                let mut out = Vec::with_capacity(input.len() * 2);
                d.read_to_end(&mut out)
                    .map_err(|e| OpError::DecodeFailure {
                        op: "deflate",
                        message: e.to_string(),
                    })?;
                Ok(out)
            }
        }
    }
}

pub struct ZlibOp;
impl DecoderOp for ZlibOp {
    fn id(&self) -> &'static str {
        "zlib"
    }
    fn name(&self) -> &'static str {
        "zlib"
    }
    fn group(&self) -> &'static str {
        "compression"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => {
                let mut e =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(input).map_err(|e| OpError::DecodeFailure {
                    op: "zlib",
                    message: e.to_string(),
                })?;
                e.finish().map_err(|e| OpError::DecodeFailure {
                    op: "zlib",
                    message: e.to_string(),
                })
            }
            Direction::Decode => {
                let mut d = flate2::read::ZlibDecoder::new(input);
                let mut out = Vec::with_capacity(input.len() * 2);
                d.read_to_end(&mut out)
                    .map_err(|e| OpError::DecodeFailure {
                        op: "zlib",
                        message: e.to_string(),
                    })?;
                Ok(out)
            }
        }
    }
}

pub struct BrotliOp;
impl DecoderOp for BrotliOp {
    fn id(&self) -> &'static str {
        "brotli"
    }
    fn name(&self) -> &'static str {
        "brotli"
    }
    fn group(&self) -> &'static str {
        "compression"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => {
                let mut out = Vec::with_capacity(input.len());
                let params = brotli::enc::BrotliEncoderParams {
                    quality: 5,
                    ..Default::default()
                };
                brotli::BrotliCompress(&mut std::io::Cursor::new(input), &mut out, &params)
                    .map_err(|e| OpError::DecodeFailure {
                        op: "brotli",
                        message: e.to_string(),
                    })?;
                Ok(out)
            }
            Direction::Decode => {
                let mut out = Vec::with_capacity(input.len() * 2);
                brotli::BrotliDecompress(&mut std::io::Cursor::new(input), &mut out).map_err(
                    |e| OpError::DecodeFailure {
                        op: "brotli",
                        message: e.to_string(),
                    },
                )?;
                Ok(out)
            }
        }
    }
}

pub struct ZstdOp;
impl DecoderOp for ZstdOp {
    fn id(&self) -> &'static str {
        "zstd"
    }
    fn name(&self) -> &'static str {
        "zstd"
    }
    fn group(&self) -> &'static str {
        "compression"
    }
    fn directions(&self) -> Directions {
        Directions::Both
    }
    fn apply(&self, input: &[u8], dir: Direction, _: &Args) -> Result<Vec<u8>, OpError> {
        match dir {
            Direction::Encode => {
                zstd::stream::encode_all(input, 3).map_err(|e| OpError::DecodeFailure {
                    op: "zstd",
                    message: e.to_string(),
                })
            }
            Direction::Decode => {
                zstd::stream::decode_all(input).map_err(|e| OpError::DecodeFailure {
                    op: "zstd",
                    message: e.to_string(),
                })
            }
        }
    }
}
