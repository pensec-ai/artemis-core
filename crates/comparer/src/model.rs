//! Diff result types.
//!
//! Spans carry byte offsets back into the original `left` and `right` inputs
//! so the frontend can render the source text with overlays without re-running
//! the diff. `region_tag` is `Some` only for `HttpToken` mode.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Granularity {
    Word,
    Line,
    Byte,
    HttpToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeTag {
    Equal,
    Insert,
    Delete,
    Replace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ByteRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeSpan {
    pub tag: ChangeTag,
    pub left: Option<ByteRange>,
    pub right: Option<ByteRange>,
    /// Region label for `HttpToken` granularity (e.g. "header:Host", "body").
    pub region_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffStats {
    pub added: usize,
    pub removed: usize,
    pub similarity: f32,
    pub equal_runs: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffResult {
    pub granularity: Granularity,
    pub spans: Vec<ChangeSpan>,
    pub stats: DiffStats,
}
