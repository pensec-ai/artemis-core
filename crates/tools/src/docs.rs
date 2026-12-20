//! `docs.search` — a searchable, compile-time-embedded copy of the Artemis
//! user guide, so the agent can answer "how do I …" questions about the app
//! itself with a doc-cited snippet instead of guessing.
//!
//! The markdown in `docs/user/` is embedded with [`include_dir`] and indexed
//! with a small hand-rolled BM25 ranker over the sections (split at `#` / `##`
//! / `###` headings) — the corpus is tiny (a few dozen sections), so a
//! full-text search engine isn't worth the dependency.
//!
//! Low tier: a pure read against an embedded, read-only corpus.

use std::collections::HashMap;
use std::sync::OnceLock;

use artemis_capability_bus::{Tier, ToolCtx, ToolError, ToolHandler};
use async_trait::async_trait;
use include_dir::{include_dir, Dir, File};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::deps::AppDeps;

static DOCS: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../docs/user");

const BM25_K1: f32 = 1.4;
const BM25_B: f32 = 0.75;

const STOP_WORDS: &[&str] = &[
    "the", "a", "an", "and", "or", "but", "if", "of", "to", "in", "on", "at", "for", "with", "is",
    "are", "was", "were", "be", "been", "being", "as", "it", "its", "this", "that", "these",
    "those", "by", "from", "up", "out", "into", "than", "then", "so", "can", "will", "would",
    "could", "should", "do", "does", "did", "you", "your", "yours", "i", "we", "our", "they",
    "them", "their", "he", "she", "him", "her", "his", "hers", "what", "which", "who", "whom",
    "when", "where", "why", "how", "no", "not", "only", "own", "same", "very", "just", "also",
    "any", "all", "both", "each", "more", "most", "other", "some", "such", "too", "over", "under",
    "about",
];

/// One indexed chunk of the corpus: a heading plus its body up to the next
/// heading.
#[derive(Debug, Clone)]
struct Section {
    page: String,
    heading: String,
    /// Full unrendered markdown of the section (heading line + body).
    body: String,
    anchor: String,
    tokens: Vec<String>,
}

/// One ranked search hit.
#[derive(Debug, Clone)]
pub struct DocHit {
    pub page: String,
    pub heading: String,
    pub anchor: String,
    pub snippet: String,
    pub score: f32,
}

/// The built BM25 index over the embedded user guide.
#[derive(Debug)]
pub struct DocsIndex {
    sections: Vec<Section>,
    /// term -> (section index, term frequency).
    postings: HashMap<String, Vec<(usize, u32)>>,
    /// Inverse document frequency per term.
    idf: HashMap<String, f32>,
    avg_doclen: f32,
}

impl DocsIndex {
    /// Build the index once; subsequent calls are free.
    pub fn shared() -> &'static DocsIndex {
        static SHARED: OnceLock<DocsIndex> = OnceLock::new();
        SHARED.get_or_init(DocsIndex::build)
    }

    fn build() -> Self {
        let mut sections = Vec::new();
        for entry in walk_md(&DOCS) {
            let path = entry.path().to_string_lossy().to_string();
            let Some(content) = entry.contents_utf8() else {
                continue;
            };
            for s in split_sections(&path, content) {
                sections.push(s);
            }
        }

        let mut postings: HashMap<String, Vec<(usize, u32)>> = HashMap::new();
        let mut total_len: u64 = 0;
        for (i, sec) in sections.iter().enumerate() {
            total_len += sec.tokens.len() as u64;
            let mut tf: HashMap<&str, u32> = HashMap::new();
            for t in &sec.tokens {
                *tf.entry(t.as_str()).or_default() += 1;
            }
            for (term, count) in tf {
                postings
                    .entry(term.to_string())
                    .or_default()
                    .push((i, count));
            }
        }
        let n = sections.len() as f32;
        let mut idf = HashMap::with_capacity(postings.len());
        for (term, posts) in &postings {
            let df = posts.len() as f32;
            let v = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            idf.insert(term.clone(), v.max(0.0));
        }
        let avg_doclen = if sections.is_empty() {
            0.0
        } else {
            total_len as f32 / sections.len() as f32
        };

        DocsIndex {
            sections,
            postings,
            idf,
            avg_doclen,
        }
    }

    /// Rank the corpus sections against `query`, returning the top `limit`.
    pub fn search(&self, query: &str, limit: usize) -> Vec<DocHit> {
        let qtokens = tokenise(query);
        if qtokens.is_empty() {
            return Vec::new();
        }
        let mut scores: HashMap<usize, f32> = HashMap::new();
        for q in &qtokens {
            let Some(posts) = self.postings.get(q) else {
                continue;
            };
            let idf = self.idf.get(q).copied().unwrap_or(0.0);
            for &(sec_id, tf) in posts {
                let dl = self.sections[sec_id].tokens.len() as f32;
                let denom =
                    tf as f32 + BM25_K1 * (1.0 - BM25_B + BM25_B * dl / self.avg_doclen.max(1.0));
                let score = idf * (tf as f32 * (BM25_K1 + 1.0)) / denom.max(1e-6);
                *scores.entry(sec_id).or_insert(0.0) += score;
            }
        }
        let mut ranked: Vec<(usize, f32)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        ranked.truncate(limit);
        ranked
            .into_iter()
            .map(|(i, score)| {
                let sec = &self.sections[i];
                DocHit {
                    page: sec.page.clone(),
                    heading: sec.heading.clone(),
                    anchor: sec.anchor.clone(),
                    snippet: snippet_for(&sec.body, &qtokens, 320),
                    score,
                }
            })
            .collect()
    }

    /// Section count — used by the tests.
    pub fn section_count(&self) -> usize {
        self.sections.len()
    }
}

fn walk_md<'a>(dir: &'a Dir<'_>) -> Vec<&'a File<'a>> {
    let mut out = Vec::new();
    fn rec<'a>(d: &'a Dir<'_>, out: &mut Vec<&'a File<'a>>) {
        for f in d.files() {
            let is_md = f.path().extension().map(|e| e == "md").unwrap_or(false);
            let is_readme = f
                .path()
                .file_name()
                .map(|n| n == "README.md")
                .unwrap_or(false);
            if is_md && !is_readme {
                out.push(f);
            }
        }
        for sd in d.dirs() {
            rec(sd, out);
        }
    }
    rec(dir, &mut out);
    out
}

/// Split a markdown file into sections at `#` / `##` / `###` boundaries. The
/// preamble above the first heading becomes an "Overview" section.
fn split_sections(page: &str, content: &str) -> Vec<Section> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut current_heading = String::from("Overview");
    let mut current_body = String::new();

    let flush = |sections: &mut Vec<(String, String)>, heading: &str, body: &str| {
        if !body.trim().is_empty() {
            sections.push((heading.to_string(), body.to_string()));
        }
    };

    for line in content.lines() {
        let is_heading =
            line.starts_with("# ") || line.starts_with("## ") || line.starts_with("### ");
        if is_heading {
            flush(&mut sections, &current_heading, &current_body);
            current_heading = line.trim_start_matches('#').trim().to_string();
            current_body = format!("{line}\n");
        } else {
            current_body.push_str(line);
            current_body.push('\n');
        }
    }
    flush(&mut sections, &current_heading, &current_body);

    sections
        .into_iter()
        .map(|(heading, body)| {
            let anchor = format!("{page}#{}", slugify(&heading));
            let tokens = tokenise(&body);
            Section {
                page: page.to_string(),
                heading,
                body,
                anchor,
                tokens,
            }
        })
        .collect()
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in s.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn tokenise(s: &str) -> Vec<String> {
    let lower = s.to_lowercase();
    let mut out = Vec::new();
    let mut buf = String::new();
    for c in lower.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            buf.push(c);
        } else if !buf.is_empty() {
            push_token(&mut out, std::mem::take(&mut buf));
        }
    }
    if !buf.is_empty() {
        push_token(&mut out, buf);
    }
    out
}

fn push_token(out: &mut Vec<String>, t: String) {
    if t.len() < 2 {
        return;
    }
    if STOP_WORDS.contains(&t.as_str()) {
        return;
    }
    out.push(t);
}

/// Pick a contiguous window around the densest match for the query terms,
/// stripping the leading heading line (it is surfaced separately).
fn snippet_for(body: &str, qtokens: &[String], max_len: usize) -> String {
    let lower = body.to_lowercase();
    let mut best_pos: Option<usize> = None;
    for q in qtokens {
        if let Some(pos) = lower.find(q.as_str()) {
            best_pos = Some(match best_pos {
                Some(p) => p.min(pos),
                None => pos,
            });
        }
    }
    let start = best_pos.map(|p| p.saturating_sub(max_len / 4)).unwrap_or(0);
    // Keep the window on char boundaries.
    let start = floor_char_boundary(body, start);
    let end = floor_char_boundary(body, (start + max_len).min(body.len()));
    let mut s = body[start..end].to_string();
    if start > 0 {
        s = format!("…{s}");
    }
    if end < body.len() {
        s.push('…');
    }
    // Strip a leading heading line if the window started at the top.
    if let Some(rest) = s.strip_prefix('#').map(|r| r.trim_start_matches('#')) {
        if let Some(nl) = rest.find('\n') {
            s = rest[nl + 1..].trim_start().to_string();
        }
    }
    s
}

/// `str::floor_char_boundary` is unstable, so inline a small equivalent.
fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

// ---------------------------------------------------------------------------
// docs.search tool
// ---------------------------------------------------------------------------

fn default_limit() -> u32 {
    5
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsSearchArgs {
    /// Free-text question. Tokenised and ranked with BM25; common English
    /// stop-words are dropped (so "how do I capture HTTPS?" reduces to
    /// ["capture", "https"]).
    pub query: String,
    /// Max hits to return (default 5, capped at 20). Each hit is one section
    /// of one page.
    #[serde(default = "default_limit")]
    pub limit: u32,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct DocsHitIO {
    /// Source markdown filename, e.g. `intruder.md`.
    pub page: String,
    /// Heading the section sits under.
    pub heading: String,
    /// Deep-link anchor, e.g. `intruder.md#attack-types`.
    pub anchor: String,
    /// A short window around the densest match, heading stripped.
    pub snippet: String,
    /// BM25 relevance score; higher is more relevant.
    pub score: f32,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct DocsSearchOut {
    /// Ranked hits, most relevant first.
    pub items: Vec<DocsHitIO>,
}

pub struct DocsSearch;

#[async_trait]
impl ToolHandler<AppDeps> for DocsSearch {
    fn name(&self) -> &'static str {
        "docs.search"
    }
    fn description(&self) -> &'static str {
        "Search the bundled Artemis user guide and return the most relevant \
         headings + snippets, so you can give the user accurate, doc-backed \
         advice on how to use the app. Call this whenever the user asks 'how \
         do I …' about Artemis itself."
    }
    fn tier(&self) -> Tier {
        Tier::Low
    }
    type Args = DocsSearchArgs;
    type Output = DocsSearchOut;

    async fn call(
        &self,
        _ctx: &ToolCtx<'_, AppDeps>,
        args: Self::Args,
    ) -> Result<Self::Output, ToolError> {
        let limit = args.limit.clamp(1, 20) as usize;
        let hits = DocsIndex::shared().search(&args.query, limit);
        Ok(DocsSearchOut {
            items: hits
                .into_iter()
                .map(|h| DocsHitIO {
                    page: h.page,
                    heading: h.heading,
                    anchor: h.anchor,
                    snippet: h.snippet,
                    score: h.score,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_has_sections() {
        let idx = DocsIndex::shared();
        assert!(
            idx.section_count() > 10,
            "expected many sections from docs/user, got {}",
            idx.section_count()
        );
    }

    #[test]
    fn finds_proxy_page_for_https_question() {
        let idx = DocsIndex::shared();
        let hits = idx.search("how do I capture HTTPS traffic", 5);
        assert!(!hits.is_empty(), "no hits for proxy query");
        let pages: Vec<&str> = hits.iter().take(3).map(|h| h.page.as_str()).collect();
        assert!(
            pages
                .iter()
                .any(|p| p.contains("proxy") || p.contains("getting-started")),
            "expected a proxy/getting-started page in top 3, got {pages:?}"
        );
    }

    #[test]
    fn finds_intruder_for_fuzzing_question() {
        let idx = DocsIndex::shared();
        let hits = idx.search("how do I fuzz a request with payloads", 5);
        assert!(!hits.is_empty());
        assert!(
            hits.iter().any(|h| h.page.contains("intruder")),
            "expected intruder.md in top 5: {hits:?}"
        );
    }

    #[test]
    fn empty_and_stopword_queries_return_nothing() {
        let idx = DocsIndex::shared();
        assert!(idx.search("", 5).is_empty());
        assert!(idx.search("the and or", 5).is_empty());
    }

    #[test]
    fn tokenise_drops_short_and_stopwords() {
        let toks = tokenise("The proxy captures HTTPS traffic on a port");
        assert!(toks.contains(&"proxy".to_string()));
        assert!(toks.contains(&"https".to_string()));
        assert!(toks.contains(&"traffic".to_string()));
        assert!(!toks.contains(&"the".to_string()));
        assert!(!toks.contains(&"on".to_string()));
        assert!(!toks.contains(&"a".to_string()));
    }
}
