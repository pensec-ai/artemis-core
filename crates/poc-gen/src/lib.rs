//! # artemis-poc-gen
//!
//! Pure proof-of-concept generators for the manual tools: a CSRF
//! PoC builder and a Clickbandit (clickjacking) PoC builder. No I/O, no
//! network — each takes a description and returns self-contained HTML, so
//! they are trivially unit-testable and safe to drive from the bus.

pub mod clickbandit;
pub mod csrf;

pub use clickbandit::{clickbandit_poc, ClickbanditOpts};
pub use csrf::{csrf_poc, CsrfInput, CsrfPoc, CsrfStrategy};

/// Minimal HTML-attribute escaping for values spliced into generated markup.
/// These PoCs are inert files the operator hosts themselves, but we still
/// escape so a target URL with quotes can't break out of the attribute.
pub(crate) fn escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape text node content (not attributes).
pub(crate) fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}
