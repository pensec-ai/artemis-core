//! Payload processor pipeline. A processor transforms a payload byte string
//! before it is spliced into the request template; pipelines chain several so
//! users can compose e.g. `prefix → base64-encode` without a built-in per
//! combination.
//!
//! Regex variants use `regex::bytes::Regex` because payloads can be raw binary
//! (file generators, hash digests) that the text-only `regex::Regex` would
//! refuse to match. `RegexBuilder` is capped at a 1 MB size limit so an
//! oversized pattern can't blow up memory.

use base64::Engine;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use percent_encoding::{percent_decode, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error("invalid input for {processor}: {reason}")]
    InvalidInput {
        processor: &'static str,
        reason: String,
    },
    #[error("regex compile: {0}")]
    RegexCompile(String),
    #[error("hmac key error: {0}")]
    HmacKey(String),
}

/// One step in the pipeline. `Ok(Some(b))` feeds the next step; `Ok(None)`
/// skips the entire row; `Err(_)` aborts the attack.
pub trait Processor: Send + Sync {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError>;
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum B64Flavour {
    Standard,
    UrlSafe,
    NoPad,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Blake3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProcessorConfig {
    Prefix {
        text: String,
    },
    Suffix {
        text: String,
    },
    UrlEncode,
    UrlDecode,
    Base64Encode {
        #[serde(default = "default_b64")]
        flavour: B64Flavour,
    },
    Base64Decode {
        #[serde(default = "default_b64")]
        flavour: B64Flavour,
    },
    HexEncode {
        #[serde(default)]
        upper: bool,
    },
    HexDecode,
    Hash {
        algo: HashAlgo,
    },
    Hmac {
        algo: HashAlgo,
        key: Vec<u8>,
    },
    RegexReplace {
        pattern: String,
        replacement: String,
    },
    SkipIfMatches {
        pattern: String,
    },
}

fn default_b64() -> B64Flavour {
    B64Flavour::Standard
}

pub struct ProcessorChain {
    steps: Vec<Box<dyn Processor>>,
}

impl ProcessorChain {
    /// Compile a list of configs into runnable processors. Regex compile
    /// errors are reported here rather than per-call so attacks can be
    /// rejected up-front.
    pub fn from_configs(configs: &[ProcessorConfig]) -> Result<Self, ProcessError> {
        let mut steps: Vec<Box<dyn Processor>> = Vec::with_capacity(configs.len());
        for c in configs {
            steps.push(build_one(c)?);
        }
        Ok(Self { steps })
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    pub fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let mut current = input;
        for step in &self.steps {
            match step.process(current)? {
                Some(b) => current = b,
                None => return Ok(None),
            }
        }
        Ok(Some(current))
    }
}

fn build_one(c: &ProcessorConfig) -> Result<Box<dyn Processor>, ProcessError> {
    Ok(match c {
        ProcessorConfig::Prefix { text } => Box::new(Prefix(text.clone().into_bytes())),
        ProcessorConfig::Suffix { text } => Box::new(Suffix(text.clone().into_bytes())),
        ProcessorConfig::UrlEncode => Box::new(UrlEncode),
        ProcessorConfig::UrlDecode => Box::new(UrlDecode),
        ProcessorConfig::Base64Encode { flavour } => Box::new(B64Encode(*flavour)),
        ProcessorConfig::Base64Decode { flavour } => Box::new(B64Decode(*flavour)),
        ProcessorConfig::HexEncode { upper } => Box::new(HexEncodeProc { upper: *upper }),
        ProcessorConfig::HexDecode => Box::new(HexDecodeProc),
        ProcessorConfig::Hash { algo } => Box::new(HashProc { algo: *algo }),
        ProcessorConfig::Hmac { algo, key } => Box::new(HmacProc {
            algo: *algo,
            key: key.clone(),
        }),
        ProcessorConfig::RegexReplace {
            pattern,
            replacement,
        } => {
            let regex = compile_bytes_regex(pattern)?;
            Box::new(RegexReplaceProc {
                regex,
                replacement: replacement.clone().into_bytes(),
            })
        }
        ProcessorConfig::SkipIfMatches { pattern } => {
            let regex = compile_bytes_regex(pattern)?;
            Box::new(SkipIfProc { regex })
        }
    })
}

fn compile_bytes_regex(pattern: &str) -> Result<regex::bytes::Regex, ProcessError> {
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| ProcessError::RegexCompile(e.to_string()))
}

// ---- builtins ------------------------------------------------------------

struct Prefix(Vec<u8>);
impl Processor for Prefix {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let mut out = Vec::with_capacity(self.0.len() + input.len());
        out.extend_from_slice(&self.0);
        out.extend_from_slice(&input);
        Ok(Some(Bytes::from(out)))
    }
}

struct Suffix(Vec<u8>);
impl Processor for Suffix {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let mut out = Vec::with_capacity(self.0.len() + input.len());
        out.extend_from_slice(&input);
        out.extend_from_slice(&self.0);
        Ok(Some(Bytes::from(out)))
    }
}

struct UrlEncode;
impl Processor for UrlEncode {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        // utf8_percent_encode wants &str; round-trip via lossy.
        let s = String::from_utf8_lossy(&input);
        let encoded: String = utf8_percent_encode(&s, NON_ALPHANUMERIC).collect();
        Ok(Some(Bytes::from(encoded.into_bytes())))
    }
}

struct UrlDecode;
impl Processor for UrlDecode {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let decoded = percent_decode(&input).collect::<Vec<u8>>();
        Ok(Some(Bytes::from(decoded)))
    }
}

struct B64Encode(B64Flavour);
impl Processor for B64Encode {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let s = match self.0 {
            B64Flavour::Standard => base64::engine::general_purpose::STANDARD.encode(&input),
            B64Flavour::UrlSafe => base64::engine::general_purpose::URL_SAFE.encode(&input),
            B64Flavour::NoPad => base64::engine::general_purpose::STANDARD_NO_PAD.encode(&input),
        };
        Ok(Some(Bytes::from(s.into_bytes())))
    }
}

struct B64Decode(B64Flavour);
impl Processor for B64Decode {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let bytes = match self.0 {
            B64Flavour::Standard => base64::engine::general_purpose::STANDARD.decode(&input),
            B64Flavour::UrlSafe => base64::engine::general_purpose::URL_SAFE.decode(&input),
            B64Flavour::NoPad => base64::engine::general_purpose::STANDARD_NO_PAD.decode(&input),
        }
        .map_err(|e| ProcessError::InvalidInput {
            processor: "base64-decode",
            reason: e.to_string(),
        })?;
        Ok(Some(Bytes::from(bytes)))
    }
}

struct HexEncodeProc {
    upper: bool,
}
impl Processor for HexEncodeProc {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let s = if self.upper {
            hex::encode_upper(&input)
        } else {
            hex::encode(&input)
        };
        Ok(Some(Bytes::from(s.into_bytes())))
    }
}

struct HexDecodeProc;
impl Processor for HexDecodeProc {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let bytes = hex::decode(&input).map_err(|e| ProcessError::InvalidInput {
            processor: "hex-decode",
            reason: e.to_string(),
        })?;
        Ok(Some(Bytes::from(bytes)))
    }
}

struct HashProc {
    algo: HashAlgo,
}
impl Processor for HashProc {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        use md5::Md5;
        use sha1::{Digest, Sha1};
        use sha2::{Sha256, Sha384, Sha512};
        let digest_hex: String = match self.algo {
            HashAlgo::Md5 => {
                let mut h = Md5::new();
                h.update(&input);
                hex::encode(h.finalize())
            }
            HashAlgo::Sha1 => {
                let mut h = Sha1::new();
                h.update(&input);
                hex::encode(h.finalize())
            }
            HashAlgo::Sha256 => {
                let mut h = Sha256::new();
                h.update(&input);
                hex::encode(h.finalize())
            }
            HashAlgo::Sha384 => {
                let mut h = Sha384::new();
                h.update(&input);
                hex::encode(h.finalize())
            }
            HashAlgo::Sha512 => {
                let mut h = Sha512::new();
                h.update(&input);
                hex::encode(h.finalize())
            }
            HashAlgo::Blake3 => {
                let h = blake3::hash(&input);
                hex::encode(h.as_bytes())
            }
        };
        Ok(Some(Bytes::from(digest_hex.into_bytes())))
    }
}

struct HmacProc {
    algo: HashAlgo,
    key: Vec<u8>,
}
impl Processor for HmacProc {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        use sha1::Sha1;
        use sha2::{Sha256, Sha384, Sha512};
        let hex_str = match self.algo {
            HashAlgo::Md5 => {
                let mut mac = Hmac::<md5::Md5>::new_from_slice(&self.key)
                    .map_err(|e| ProcessError::HmacKey(e.to_string()))?;
                mac.update(&input);
                hex::encode(mac.finalize().into_bytes())
            }
            HashAlgo::Sha1 => {
                let mut mac = Hmac::<Sha1>::new_from_slice(&self.key)
                    .map_err(|e| ProcessError::HmacKey(e.to_string()))?;
                mac.update(&input);
                hex::encode(mac.finalize().into_bytes())
            }
            HashAlgo::Sha256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)
                    .map_err(|e| ProcessError::HmacKey(e.to_string()))?;
                mac.update(&input);
                hex::encode(mac.finalize().into_bytes())
            }
            HashAlgo::Sha384 => {
                let mut mac = Hmac::<Sha384>::new_from_slice(&self.key)
                    .map_err(|e| ProcessError::HmacKey(e.to_string()))?;
                mac.update(&input);
                hex::encode(mac.finalize().into_bytes())
            }
            HashAlgo::Sha512 => {
                let mut mac = Hmac::<Sha512>::new_from_slice(&self.key)
                    .map_err(|e| ProcessError::HmacKey(e.to_string()))?;
                mac.update(&input);
                hex::encode(mac.finalize().into_bytes())
            }
            HashAlgo::Blake3 => {
                if self.key.len() != 32 {
                    return Err(ProcessError::HmacKey(format!(
                        "blake3 keyed hash needs a 32-byte key, got {}",
                        self.key.len()
                    )));
                }
                let mut k = [0u8; 32];
                k.copy_from_slice(&self.key);
                let mac = blake3::keyed_hash(&k, &input);
                hex::encode(mac.as_bytes())
            }
        };
        Ok(Some(Bytes::from(hex_str.into_bytes())))
    }
}

struct RegexReplaceProc {
    regex: regex::bytes::Regex,
    replacement: Vec<u8>,
}
impl Processor for RegexReplaceProc {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        let replaced = self.regex.replace_all(&input, self.replacement.as_slice());
        Ok(Some(Bytes::from(replaced.into_owned())))
    }
}

struct SkipIfProc {
    regex: regex::bytes::Regex,
}
impl Processor for SkipIfProc {
    fn process(&self, input: Bytes) -> Result<Option<Bytes>, ProcessError> {
        if self.regex.is_match(&input) {
            Ok(None)
        } else {
            Ok(Some(input))
        }
    }
}

// ---- preview helper ------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ProcessorTestResult {
    /// `None` means "this processor would skip the row".
    pub output: Option<Vec<u8>>,
    /// Best-effort printable preview (control bytes → '·').
    pub printable_preview: String,
}

/// Run a single config against a sample byte string. Used by the UI's
/// "Test on sample" affordance — no attack state, no IO.
pub fn test_processor(
    config: &ProcessorConfig,
    sample: &[u8],
) -> Result<ProcessorTestResult, ProcessError> {
    let chain = ProcessorChain::from_configs(std::slice::from_ref(config))?;
    let result = chain.process(Bytes::copy_from_slice(sample))?;
    let printable_preview = match &result {
        Some(b) => printable(b),
        None => "(skip)".to_string(),
    };
    Ok(ProcessorTestResult {
        output: result.map(|b| b.to_vec()),
        printable_preview,
    })
}

fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { '·' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_one(c: ProcessorConfig, input: &[u8]) -> Option<Vec<u8>> {
        let chain = ProcessorChain::from_configs(&[c]).unwrap();
        chain
            .process(Bytes::copy_from_slice(input))
            .unwrap()
            .map(|b| b.to_vec())
    }

    #[test]
    fn prefix_and_suffix_wrap_input() {
        assert_eq!(
            run_one(ProcessorConfig::Prefix { text: "X".into() }, b"abc"),
            Some(b"Xabc".to_vec()),
        );
        assert_eq!(
            run_one(ProcessorConfig::Suffix { text: "Y".into() }, b"abc"),
            Some(b"abcY".to_vec()),
        );
    }

    #[test]
    fn base64_encode_round_trip() {
        let enc = run_one(
            ProcessorConfig::Base64Encode {
                flavour: B64Flavour::Standard,
            },
            b"hello",
        )
        .unwrap();
        assert_eq!(enc, b"aGVsbG8=".to_vec());
        let dec = run_one(
            ProcessorConfig::Base64Decode {
                flavour: B64Flavour::Standard,
            },
            &enc,
        )
        .unwrap();
        assert_eq!(dec, b"hello".to_vec());
    }

    #[test]
    fn hex_encode_round_trip_lower_and_upper() {
        let enc = run_one(ProcessorConfig::HexEncode { upper: false }, &[0xab, 0xcd]).unwrap();
        assert_eq!(enc, b"abcd".to_vec());
        let enc_u = run_one(ProcessorConfig::HexEncode { upper: true }, &[0xab, 0xcd]).unwrap();
        assert_eq!(enc_u, b"ABCD".to_vec());
        let dec = run_one(ProcessorConfig::HexDecode, b"ABCD").unwrap();
        assert_eq!(dec, vec![0xAB, 0xCD]);
    }

    #[test]
    fn url_codec_round_trips() {
        let enc = run_one(ProcessorConfig::UrlEncode, b"a b/c").unwrap();
        assert_eq!(enc, b"a%20b%2Fc".to_vec());
        let dec = run_one(ProcessorConfig::UrlDecode, b"a%20b%2Fc").unwrap();
        assert_eq!(dec, b"a b/c".to_vec());
    }

    #[test]
    fn sha256_matches_known_vector() {
        let h = run_one(
            ProcessorConfig::Hash {
                algo: HashAlgo::Sha256,
            },
            b"abc",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(h).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector() {
        // RFC 4231 §4.2: key = 0x0b * 20, data = "Hi There"
        let cfg = ProcessorConfig::Hmac {
            algo: HashAlgo::Sha256,
            key: vec![0x0b; 20],
        };
        let h = run_one(cfg, b"Hi There").unwrap();
        assert_eq!(
            String::from_utf8(h).unwrap(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        );
    }

    #[test]
    fn skip_if_matches_returns_none_on_hit() {
        let cfg = ProcessorConfig::SkipIfMatches {
            pattern: "admin".into(),
        };
        assert_eq!(run_one(cfg.clone(), b"abc"), Some(b"abc".to_vec()));
        assert_eq!(run_one(cfg, b"x_admin_y"), None);
    }

    #[test]
    fn regex_replace_swaps_digits() {
        let cfg = ProcessorConfig::RegexReplace {
            pattern: r"\d+".into(),
            replacement: "0".into(),
        };
        let out = run_one(cfg, b"foo42bar9").unwrap();
        assert_eq!(out, b"foo0bar0".to_vec());
    }

    #[test]
    fn chain_order_matters() {
        // [prefix("X"), b64-encode] vs [b64-encode, prefix("X")]
        let chain1 = ProcessorChain::from_configs(&[
            ProcessorConfig::Prefix { text: "X".into() },
            ProcessorConfig::Base64Encode {
                flavour: B64Flavour::Standard,
            },
        ])
        .unwrap();
        let chain2 = ProcessorChain::from_configs(&[
            ProcessorConfig::Base64Encode {
                flavour: B64Flavour::Standard,
            },
            ProcessorConfig::Prefix { text: "X".into() },
        ])
        .unwrap();
        let a = chain1.process(Bytes::from_static(b"abc")).unwrap().unwrap();
        let b = chain2.process(Bytes::from_static(b"abc")).unwrap().unwrap();
        assert_ne!(a, b);
        // chain1: base64("Xabc") = "WGFiYw=="
        assert_eq!(&a[..], b"WGFiYw==");
        // chain2: "X" + base64("abc") = "X" + "YWJj" = "XYWJj"
        assert_eq!(&b[..], b"XYWJj");
    }

    #[test]
    fn chain_propagates_skip() {
        let chain = ProcessorChain::from_configs(&[
            ProcessorConfig::SkipIfMatches {
                pattern: "admin".into(),
            },
            ProcessorConfig::Base64Encode {
                flavour: B64Flavour::Standard,
            },
        ])
        .unwrap();
        // Hits skip → never base64s.
        assert!(chain
            .process(Bytes::from_static(b"admin"))
            .unwrap()
            .is_none());
        // Misses skip → reaches base64.
        let out = chain.process(Bytes::from_static(b"abc")).unwrap().unwrap();
        assert_eq!(&out[..], b"YWJj");
    }

    #[test]
    fn invalid_regex_rejected_at_compile_time() {
        let err = ProcessorChain::from_configs(&[ProcessorConfig::SkipIfMatches {
            pattern: "(unclosed".into(),
        }])
        .err()
        .expect("invalid regex should not compile");
        assert!(matches!(err, ProcessError::RegexCompile(_)));
    }
}
