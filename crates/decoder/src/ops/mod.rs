//! Op implementations + registry.

mod base64;
mod compression;
mod display;
mod hash;
mod hex;
mod hmac;
mod html;
mod jwt;
mod unicode;
mod url;

use crate::op::DecoderOp;

/// Build the static registry of every op the decoder knows about.
pub fn all_ops() -> Vec<Box<dyn DecoderOp>> {
    vec![
        Box::new(url::UrlOp),
        Box::new(url::UrlPlusOp),
        Box::new(base64::Base64Op),
        Box::new(base64::Base64UrlOp),
        Box::new(base64::Base64NoPadOp),
        Box::new(hex::HexOp),
        Box::new(hex::HexUpperOp),
        Box::new(html::HtmlEntitiesOp),
        Box::new(unicode::UnicodeEscapeOp),
        Box::new(compression::GzipOp),
        Box::new(compression::DeflateOp),
        Box::new(compression::ZlibOp),
        Box::new(compression::BrotliOp),
        Box::new(compression::ZstdOp),
        Box::new(jwt::JwtOp),
        Box::new(hash::Md5Op),
        Box::new(hash::Sha1Op),
        Box::new(hash::Sha256Op),
        Box::new(hash::Sha384Op),
        Box::new(hash::Sha512Op),
        Box::new(hash::Blake3Op),
        Box::new(hmac::HmacSha1Op),
        Box::new(hmac::HmacSha256Op),
        Box::new(hmac::HmacSha512Op),
        Box::new(display::AsciiHexOp),
        Box::new(display::BinaryOp),
        Box::new(display::OctalOp),
        Box::new(display::DecimalOp),
    ]
}
