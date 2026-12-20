//! Passive checks: non-invasive detections that observe a single captured
//! request/response pair and file findings without sending any new request.
//! Each is a small [`artemis_scanner::PassiveCheck`] grouped by theme into a
//! submodule.

pub mod cache;
pub mod content;
pub mod cookies;
pub mod cors;
pub mod disclosure;
pub mod exposure;
pub mod forms;
pub mod headers;
pub mod reflection;
pub mod secrets;

// Re-export the concrete checks at the module root so callers (and tests) can
// reach them as `passive::MissingHsts` without knowing the submodule layout.
pub use cache::SensitiveCache;
pub use content::MixedContent;
pub use cookies::InsecureCookieFlags;
pub use cors::PermissiveCors;
pub use disclosure::{
    DirectoryListing, PrivateLeak, ServerVersion, StackTrace, VerboseWwwAuthenticate,
};
pub use exposure::{BackupFile, ExposedApiDocs};
pub use forms::{DefaultCredPage, PasswordAutocomplete};
pub use headers::{
    MissingCsp, MissingHsts, MissingPermissionsPolicy, MissingReferrerPolicy, MissingXcto,
    MissingXfo,
};
pub use reflection::ReflectedInput;
pub use secrets::ExposedSecret;

use artemis_scanner::{Confidence, Evidence, ExchangeView, NewFinding, PassiveRegistry, Severity};

/// Number of passive checks [`register`] installs. Kept in sync with the body
/// of [`register`]; a test asserts `registry.len() == COUNT`.
pub const COUNT: usize = 21;

/// Register every built-in passive check onto `reg`. Called once at startup.
pub fn register(reg: &mut PassiveRegistry) {
    // Security response headers.
    reg.register(MissingHsts);
    reg.register(MissingCsp);
    reg.register(MissingXfo);
    reg.register(MissingXcto);
    reg.register(MissingReferrerPolicy);
    reg.register(MissingPermissionsPolicy);
    // Cookies & caching.
    reg.register(InsecureCookieFlags);
    reg.register(SensitiveCache);
    // Information disclosure.
    reg.register(ServerVersion);
    reg.register(ExposedSecret);
    reg.register(StackTrace);
    reg.register(ReflectedInput);
    reg.register(DirectoryListing);
    reg.register(PrivateLeak);
    reg.register(VerboseWwwAuthenticate);
    // HTML form hygiene.
    reg.register(PasswordAutocomplete);
    reg.register(DefaultCredPage);
    // Mixed content.
    reg.register(MixedContent);
    // Exposed surface.
    reg.register(ExposedApiDocs);
    reg.register(BackupFile);
    // Cross-origin policy.
    reg.register(PermissiveCors);
}

/// Build a [`NewFinding`] from an exchange, filling in the location
/// (`scheme`/`host`/`port`/`path`), the `scanner` source, and a single piece
/// of [`Evidence`] that links back to the originating exchange.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finding(
    ex: &ExchangeView,
    rule_id: &str,
    name: &str,
    severity: Severity,
    confidence: Confidence,
    insertion_point: Option<String>,
    detail: String,
    evidence: Evidence,
) -> NewFinding {
    NewFinding {
        rule_id: rule_id.to_string(),
        name: name.to_string(),
        severity,
        confidence,
        scheme: ex.scheme.clone(),
        host: ex.host.clone(),
        port: ex.port,
        path: ex.path().to_string(),
        insertion_point,
        detail,
        evidence: vec![evidence],
        source: "scanner".to_string(),
    }
}

/// An [`Evidence`] carrying only the back-link to the exchange plus a note.
/// The common case; checks that want byte highlights build `Evidence`
/// directly and set [`finding`]'s `evidence` argument.
pub(crate) fn evidence(ex: &ExchangeView, note: impl Into<String>) -> Evidence {
    Evidence {
        exchange_id: Some(ex.exchange_id.clone()),
        note: note.into(),
        ..Default::default()
    }
}

/// Value of the response `Content-Type` header, without any `; charset=…`
/// parameters and lowercased for comparison.
pub(crate) fn content_type(ex: &ExchangeView) -> Option<String> {
    ex.resp_header("Content-Type").map(|ct| {
        ct.split(';')
            .next()
            .unwrap_or(ct)
            .trim()
            .to_ascii_lowercase()
    })
}

/// Whether the response advertises an HTML content type.
pub(crate) fn is_html(ex: &ExchangeView) -> bool {
    content_type(ex).is_some_and(|ct| ct.contains("text/html"))
}

/// Whether the response is one we should scan as text (for secret / stack
/// trace detection). Responses with no `Content-Type` are assumed textual;
/// obvious binary/image/media types are skipped to avoid wasting work and
/// matching against random bytes.
pub(crate) fn is_textual(ex: &ExchangeView) -> bool {
    match content_type(ex) {
        None => true,
        Some(ct) => {
            const BINARY: &[&str] = &[
                "image/",
                "audio/",
                "video/",
                "font/",
                "application/octet-stream",
                "application/pdf",
                "application/zip",
                "application/gzip",
                "application/x-gzip",
                "application/wasm",
                "application/x-protobuf",
                "application/x-msdownload",
                "application/vnd.ms",
                "application/vnd.openxmlformats",
            ];
            !BINARY.iter().any(|p| ct.starts_with(p))
        }
    }
}

/// Whether a real HTTP response was captured for this exchange. Response-level
/// header checks must not fire when only the request was seen (status `0`).
pub(crate) fn has_response(ex: &ExchangeView) -> bool {
    ex.status != 0
}
