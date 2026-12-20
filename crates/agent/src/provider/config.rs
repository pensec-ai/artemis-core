//! Provider construction config + the [`build_provider`] factory.
//!
//! The API key is held in a [`Secret`] wrapper over `Zeroizing<String>`: wiped
//! on drop and redacted in `Debug`, so it can't leak through a derived `Debug`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    anthropic::AnthropicProvider,
    egress::EgressGuard,
    openai::{OpenAiProvider, Variant},
    LlmProvider, ProviderError,
};

/// A redacted, zeroized-on-drop secret (API key). Never stored or logged as
/// a plain `String`.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(Zeroizing::new(s.into()))
    }
    /// Borrow the underlying secret. Call sites keep the exposure as narrow
    /// as possible (only the HTTP auth header).
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Self {
        Secret::new(s)
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret::new(s)
    }
}

impl Default for Secret {
    fn default() -> Self {
        Secret::new(String::new())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Anthropic,
    Openai,
    OpenaiCompat,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::Openai => "openai",
            ProviderKind::OpenaiCompat => "openai-compat",
        }
    }
}

/// Feature flags for an OpenAI-compatible endpoint. Hosted OpenAI sets all
/// three; a local server (LM Studio / Ollama / vLLM / TGI) advertises only
/// what it actually supports.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct CompatFlags {
    pub native_tool_use: bool,
    pub streaming: bool,
    pub prompt_caching: bool,
}

/// Construction-time configuration for one provider. The API key is held in
/// a redacting [`Secret`]; the whole struct derives `Debug` safely because
/// of that.
#[derive(Clone, Debug)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    pub api_key: Secret,
    pub base_url: Option<String>,
    pub default_model: String,
    pub flags: CompatFlags,
}

/// Factory: turn a [`ProviderConfig`] into a boxed [`LlmProvider`].
///
/// A fresh [`EgressGuard`] is attached to EVERY provider — Anthropic included
/// — so airgap + SSRF enforcement always has somewhere to live; callers that
/// need to toggle airgap at runtime construct the provider directly with a
/// shared guard (see `build_provider_for` in the ipc crate).
pub fn build_provider(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    match config.kind {
        ProviderKind::Anthropic => {
            if config.api_key.is_empty() {
                return Err(ProviderError::MissingCredentials);
            }
            // Anthropic carries an EgressGuard too: airgap + SSRF applies to
            // EVERY provider, not just OpenAI.
            let p = AnthropicProvider::new(
                config.api_key.clone(),
                config.base_url.clone(),
                EgressGuard::shared(),
            )?;
            Ok(Arc::new(p))
        }
        ProviderKind::Openai => {
            if config.api_key.is_empty() {
                return Err(ProviderError::MissingCredentials);
            }
            let base = parse_base(config.base_url.as_deref(), "https://api.openai.com/v1")?;
            Ok(Arc::new(OpenAiProvider::new(
                Some(config.api_key.clone()),
                base,
                Variant::OpenAi,
                config.flags,
                EgressGuard::shared(),
            )?))
        }
        ProviderKind::OpenaiCompat => {
            // A local endpoint requires an explicit base_url (there is no
            // sensible default); the API key is optional.
            let base_url = config
                .base_url
                .as_deref()
                .ok_or(ProviderError::NotConfigured)?;
            let base = parse_base(Some(base_url), "")?;
            let key = if config.api_key.is_empty() {
                None
            } else {
                Some(config.api_key.clone())
            };
            Ok(Arc::new(OpenAiProvider::new(
                key,
                base,
                Variant::OpenaiCompat,
                config.flags,
                EgressGuard::shared(),
            )?))
        }
    }
}

fn parse_base(base: Option<&str>, default: &str) -> Result<url::Url, ProviderError> {
    let s = base.unwrap_or(default);
    url::Url::parse(s).map_err(|_| ProviderError::NotConfigured)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted() {
        let s = Secret::new("sk-supersecret");
        assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
        // And the config's derived Debug does not leak it either.
        let cfg = ProviderConfig {
            kind: ProviderKind::Openai,
            api_key: s,
            base_url: None,
            default_model: "gpt-4o".into(),
            flags: CompatFlags::default(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("supersecret"), "debug leaked key: {dbg}");
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn anthropic_requires_a_key() {
        let cfg = ProviderConfig {
            kind: ProviderKind::Anthropic,
            api_key: Secret::default(),
            base_url: None,
            default_model: "claude-opus-4-8".into(),
            flags: CompatFlags::default(),
        };
        assert!(matches!(
            build_provider(cfg),
            Err(ProviderError::MissingCredentials)
        ));
    }

    #[test]
    fn openai_compat_requires_base_url() {
        let cfg = ProviderConfig {
            kind: ProviderKind::OpenaiCompat,
            api_key: Secret::default(),
            base_url: None,
            default_model: "llama".into(),
            flags: CompatFlags::default(),
        };
        assert!(matches!(
            build_provider(cfg),
            Err(ProviderError::NotConfigured)
        ));
    }

    #[test]
    fn builds_each_kind() {
        // Public / loopback literals keep construction hermetic (no DNS) while
        // the SSRF guard pins each client.
        let openai = build_provider(ProviderConfig {
            kind: ProviderKind::Openai,
            api_key: Secret::new("sk-x"),
            base_url: Some("https://1.1.1.1/v1".into()),
            default_model: "gpt-4o".into(),
            flags: CompatFlags {
                native_tool_use: true,
                streaming: true,
                prompt_caching: true,
            },
        })
        .unwrap();
        assert_eq!(openai.id(), "openai");

        let compat = build_provider(ProviderConfig {
            kind: ProviderKind::OpenaiCompat,
            api_key: Secret::default(),
            base_url: Some("http://127.0.0.1:1234/v1".into()),
            default_model: "llama".into(),
            flags: CompatFlags::default(),
        })
        .unwrap();
        assert_eq!(compat.id(), "openai-compat");

        let anthropic = build_provider(ProviderConfig {
            kind: ProviderKind::Anthropic,
            api_key: Secret::new("sk-ant"),
            base_url: Some("https://1.1.1.1/v1/messages".into()),
            default_model: "claude-opus-4-8".into(),
            flags: CompatFlags::default(),
        })
        .unwrap();
        assert_eq!(anthropic.id(), "anthropic");
    }

    #[test]
    fn rejects_ssrf_base_url_at_build() {
        // A malicious/misconfigured base_url resolving to the cloud metadata
        // endpoint is rejected for BOTH provider kinds.
        for kind in [ProviderKind::Anthropic, ProviderKind::Openai] {
            let r = build_provider(ProviderConfig {
                kind,
                api_key: Secret::new("sk-x"),
                base_url: Some("http://169.254.169.254/v1".into()),
                default_model: "m".into(),
                flags: CompatFlags::default(),
            });
            assert!(r.is_err(), "{kind:?} metadata base_url should be rejected");
        }
    }
}
