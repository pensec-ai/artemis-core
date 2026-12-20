//! HTML form hygiene: password fields that permit autocomplete, and login
//! pages that advertise default credentials.

use std::sync::OnceLock;

use artemis_scanner::{Confidence, ExchangeView, NewFinding, PassiveCheck, Severity};
use regex::Regex;

use super::{evidence, finding, is_html};

/// A `<input type="password">` element, with its surrounding tag text so its
/// attributes can be inspected.
fn password_input_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Match an <input …> tag that declares type=password (quoted or bare),
        // in any attribute order.
        Regex::new(r#"(?is)<input\b[^>]*\btype\s*=\s*["']?password["']?[^>]*>"#)
            .expect("valid password-input regex")
    })
}

/// Does a tag (or `<form>`) carry an `autocomplete` value that suppresses
/// credential storage? `off`, `new-password` and `current-password` all do.
fn has_safe_autocomplete(tag: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?is)\bautocomplete\s*=\s*["']?\s*(off|new-password|current-password)\b"#)
            .expect("valid autocomplete regex")
    });
    re.is_match(tag)
}

/// Flags an HTML page whose password field (and its enclosing form) does not
/// disable autocomplete, allowing the browser to cache the credential.
pub struct PasswordAutocomplete;

impl PassiveCheck for PasswordAutocomplete {
    fn id(&self) -> &'static str {
        "form.password_autocomplete"
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn description(&self) -> &'static str {
        "Password input allows autocomplete (no autocomplete=off/new-password)"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) {
            return Vec::new();
        }
        let body = ex.resp_body_str();

        // A form-level `autocomplete="off"` covers all its inputs; treat any
        // such form tag in the document as blanket protection to avoid noise.
        static FORM_OFF: OnceLock<Regex> = OnceLock::new();
        let form_off = FORM_OFF.get_or_init(|| {
            Regex::new(r#"(?is)<form\b[^>]*\bautocomplete\s*=\s*["']?\s*off\b"#)
                .expect("valid form-autocomplete regex")
        });
        if form_off.is_match(&body) {
            return Vec::new();
        }

        // Fire once for the first password field whose own tag lacks a safe
        // autocomplete value. One finding per page keeps the output tidy.
        let Some(m) = password_input_re()
            .find_iter(&body)
            .find(|m| !has_safe_autocomplete(m.as_str()))
        else {
            return Vec::new();
        };

        vec![finding(
            ex,
            self.id(),
            "Password field permits browser autocomplete",
            self.severity(),
            Confidence::Firm,
            None,
            "This page contains an `<input type=\"password\">` whose form and \
             input element do not disable autocomplete.\n\n\
             The browser (and shared/kiosk machines) may then cache the entered \
             password, exposing it to anyone with later access to the device.\n\n\
             **Remediation:** set `autocomplete=\"off\"` on sensitive forms, or \
             `autocomplete=\"new-password\"`/`\"current-password\"` on the \
             relevant fields so password managers behave but casual caching is \
             avoided."
                .to_string(),
            evidence(
                ex,
                format!("Password input without autocomplete: {}", m.as_str()),
            ),
        )]
    }
}

/// Flags a login page whose own text advertises default credentials
/// (e.g. "default password: admin"), a strong hint the deployment was not
/// hardened after install.
pub struct DefaultCredPage;

/// Phrases that, on a page that also has a password field, indicate default
/// credentials are documented in-band.
fn default_cred_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)default\s+(?:credential|credentials|password|login|username|user\s+name|account)|\badmin\s*/\s*admin\b|\broot\s*/\s*root\b|(?:user(?:name)?|login)\s*[:=]\s*admin\b[^<]{0,40}?pass(?:word)?\s*[:=]"#,
        )
        .expect("valid default-cred regex")
    })
}

impl PassiveCheck for DefaultCredPage {
    fn id(&self) -> &'static str {
        "info.default_cred_page"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &'static str {
        "Login page text mentions default credentials"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) {
            return Vec::new();
        }
        let body = ex.resp_body_str();
        // Require an actual credential-entry form so we don't flag docs/blog
        // pages that merely discuss default passwords.
        if !password_input_re().is_match(&body) {
            return Vec::new();
        }
        let Some(m) = default_cred_re().find(&body) else {
            return Vec::new();
        };
        let matched = m.as_str().trim();
        vec![finding(
            ex,
            self.id(),
            "Login page advertises default credentials",
            self.severity(),
            Confidence::Tentative,
            None,
            format!(
                "This page presents a password field and its text references \
                 default credentials (matched: `{matched}`).\n\n\
                 Shipping or documenting default credentials on the login page \
                 itself makes it trivial for an attacker to gain access if the \
                 account was never changed after install.\n\n\
                 **Remediation:** force a credential change on first login, do \
                 not print default credentials in the UI, and verify the \
                 default account has been disabled or rotated."
            ),
            evidence(
                ex,
                format!("Default-credential hint on a login page: {matched}"),
            ),
        )]
    }
}
