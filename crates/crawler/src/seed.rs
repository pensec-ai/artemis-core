//! The hand-off from a finished crawl to the scanner and the Site map:
//! [`CrawlResult::seeds`] exposes the discovered node set as scanner seeds, and
//! each discovered node is written as a `crawl_nodes` row (with `via`, `depth`,
//! and the crawl id) so the UI can badge and filter Site-map entries.

use crate::{CrawlResult, CrawlStore, Discovered};
use anyhow::Result;

impl CrawlResult {
    /// The scanner-seed view: every node the crawl discovered.
    pub fn seeds(&self) -> &[Discovered] {
        &self.discovered
    }

    /// The POST-form seeds among the discovered nodes — the ones the scanner,
    /// not the crawler, decides whether to fire.
    pub fn form_seeds(&self) -> impl Iterator<Item = &Discovered> {
        self.discovered
            .iter()
            .filter(|d| matches!(d.via, crate::DiscoverySource::Form))
    }
}

/// Write one `crawl_nodes` row per discovered node for `crawl_id`.
pub fn write_nodes(store: &CrawlStore, crawl_id: &str, nodes: &[Discovered]) -> Result<()> {
    for d in nodes {
        store.insert_node(crawl_id, d)?;
    }
    Ok(())
}
