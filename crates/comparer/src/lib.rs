//! # Comparer
//!
//! Two-pane diff backed by `similar` (Myers + Patience). Four granularities:
//!
//! * `Word` (whitespace-delimited tokens; default for text)
//! * `Line` (one diff cell per line)
//! * `Byte` (binary-safe; for inputs that aren't UTF-8)
//! * `HttpToken` (HTTP-aware; aligns same-name headers across both sides)
//!
//! Result is a `DiffResult` whose spans are byte ranges back into the
//! original `left` / `right` inputs, so the frontend can render the source
//! text with overlays without re-running the diff.

pub mod diff;
pub mod http_split;
pub mod model;

pub use diff::{diff_bytes, diff_http, diff_text};
pub use model::{ByteRange, ChangeSpan, ChangeTag, DiffResult, DiffStats, Granularity};

/// Top-level entry point: dispatch to the right diff function based on
/// `granularity`.
pub fn diff(left: &[u8], right: &[u8], granularity: Granularity) -> DiffResult {
    match granularity {
        Granularity::Byte => diff_bytes(left, right),
        Granularity::HttpToken => diff_http(left, right),
        g @ (Granularity::Word | Granularity::Line) => diff_text(left, right, g),
    }
}
