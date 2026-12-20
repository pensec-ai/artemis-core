//! The URL frontier: a dedup set, a budget counter, and a FIFO queue.
//!
//! Dedup is keyed on a *normalized* URL so near-identical pages don't both
//! get crawled: numeric / UUID / long-hex path segments collapse to `{id}`
//! and the query string is dropped. This mirrors the findings fingerprint
//! rule (`artemis_findings::dedup::normalize_path`) so `/user/1` and
//! `/user/2` are one frontier entry — the logic is copied here rather than
//! imported to keep the crawler independent of the findings crate.
//!
//! The frontier is the sole owner of the crawl's hard ceilings: it refuses to
//! enqueue past `max_pages` or `max_depth`, and hands out at most
//! `max_requests` request slots. A worker must call [`Frontier::take_request`]
//! (which reserves a slot) before it sends, so the total number of fetches can
//! never exceed `max_requests` regardless of concurrency.

use crate::CrawlBudget;
use std::collections::{HashSet, VecDeque};
use url::Url;

/// A URL waiting to be fetched, with its depth from the nearest seed.
#[derive(Debug, Clone)]
pub struct QueuedUrl {
    pub url: Url,
    pub depth: u32,
}

/// Collapse volatile path segments to `{id}` — copied from
/// `artemis_findings::dedup::normalize_path` so the crawler's dedup key
/// matches the findings fingerprint without a crate dependency.
fn normalize_path(path: &str) -> String {
    // Strip a query string if present.
    let path = path.split('?').next().unwrap_or(path);
    let mut out = String::with_capacity(path.len());
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        if seg.is_empty() {
            continue;
        }
        if is_volatile_segment(seg) {
            out.push_str("{id}");
        } else {
            out.push_str(seg);
        }
    }
    out
}

/// A segment is "volatile" if it looks like an identifier that varies between
/// otherwise-equivalent requests: all digits, a UUID, or a long hex token.
fn is_volatile_segment(seg: &str) -> bool {
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if seg.len() == 36 && looks_like_uuid(seg) {
        return true;
    }
    if seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    false
}

fn looks_like_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let expect_dash = matches!(i, 8 | 13 | 18 | 23);
        if expect_dash {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// The dedup key for a URL: scheme + host + port + normalized path, query
/// dropped. Two URLs with the same key are considered the same crawl target.
pub fn normalize_url_key(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    let port = url.port_or_known_default().unwrap_or(0);
    format!(
        "{}://{}:{}{}",
        url.scheme(),
        host,
        port,
        normalize_path(url.path())
    )
}

/// The URL frontier. Not internally synchronized — wrap in a mutex for
/// concurrent workers.
pub struct Frontier {
    queue: VecDeque<QueuedUrl>,
    seen: HashSet<String>,
    max_requests: u32,
    max_pages: u32,
    max_depth: u32,
    /// Request slots handed out so far (reserved by [`Frontier::take_request`]).
    requests_reserved: u32,
    /// Distinct pages ever accepted into the queue.
    pages_enqueued: u32,
}

impl Frontier {
    /// A fresh frontier bounded by `budget` and `max_depth`.
    pub fn new(budget: &CrawlBudget, max_depth: u32) -> Self {
        Self {
            queue: VecDeque::new(),
            seen: HashSet::new(),
            max_requests: budget.max_requests,
            max_pages: budget.max_pages,
            max_depth,
            requests_reserved: 0,
            pages_enqueued: 0,
        }
    }

    /// Enqueue `url` at `depth`, if it is new, within depth, and within the
    /// `max_pages` ceiling. Returns `true` if it was accepted.
    ///
    /// The URL is marked seen even when rejected for budget reasons, so a
    /// later call for the same key is a cheap no-op.
    pub fn enqueue(&mut self, url: Url, depth: u32) -> bool {
        if depth > self.max_depth {
            return false;
        }
        let key = normalize_url_key(&url);
        if !self.seen.insert(key) {
            return false;
        }
        if self.pages_enqueued >= self.max_pages {
            return false;
        }
        self.pages_enqueued += 1;
        self.queue.push_back(QueuedUrl { url, depth });
        true
    }

    /// Pop the next URL (FIFO).
    pub fn pop(&mut self) -> Option<QueuedUrl> {
        self.queue.pop_front()
    }

    /// Reserve one request slot. Returns `false` once `max_requests` slots
    /// have been handed out — the caller must then not send.
    pub fn take_request(&mut self) -> bool {
        if self.requests_reserved >= self.max_requests {
            return false;
        }
        self.requests_reserved += 1;
        true
    }

    /// Whether another request slot is available without reserving it.
    pub fn can_request(&self) -> bool {
        self.requests_reserved < self.max_requests
    }

    /// Whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Number of URLs currently queued.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Request slots reserved so far.
    pub fn requests_reserved(&self) -> u32 {
        self.requests_reserved
    }

    /// Distinct pages ever accepted into the queue.
    pub fn pages_enqueued(&self) -> u32 {
        self.pages_enqueued
    }

    /// Drop every queued URL — used to stop the crawl on a deadline or abort.
    pub fn clear(&mut self) {
        self.queue.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn budget(max_requests: u32, max_pages: u32) -> CrawlBudget {
        CrawlBudget {
            max_requests,
            max_pages,
            max_duration: Duration::from_secs(60),
        }
    }

    #[test]
    fn numeric_segments_collapse_to_one_entry() {
        let mut f = Frontier::new(&budget(100, 100), 5);
        assert!(f.enqueue(Url::parse("http://h/user/1").unwrap(), 0));
        // /user/2 normalizes to the same key -> rejected as a dup.
        assert!(!f.enqueue(Url::parse("http://h/user/2").unwrap(), 0));
        assert!(!f.enqueue(Url::parse("http://h/user/99").unwrap(), 0));
        assert_eq!(f.len(), 1);
        assert_eq!(f.pages_enqueued(), 1);
    }

    #[test]
    fn query_string_is_ignored_for_dedup() {
        let mut f = Frontier::new(&budget(100, 100), 5);
        assert!(f.enqueue(Url::parse("http://h/search?q=a").unwrap(), 0));
        assert!(!f.enqueue(Url::parse("http://h/search?q=b").unwrap(), 0));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn distinct_paths_are_distinct_entries() {
        let mut f = Frontier::new(&budget(100, 100), 5);
        assert!(f.enqueue(Url::parse("http://h/a").unwrap(), 0));
        assert!(f.enqueue(Url::parse("http://h/b").unwrap(), 0));
        assert_eq!(f.len(), 2);
    }

    #[test]
    fn depth_ceiling_is_respected() {
        let mut f = Frontier::new(&budget(100, 100), 2);
        assert!(f.enqueue(Url::parse("http://h/a").unwrap(), 2));
        assert!(!f.enqueue(Url::parse("http://h/b").unwrap(), 3));
    }

    #[test]
    fn page_ceiling_is_never_exceeded() {
        let mut f = Frontier::new(&budget(100, 3), 5);
        for i in 0..10 {
            f.enqueue(Url::parse(&format!("http://h/p{i}")).unwrap(), 0);
        }
        assert_eq!(f.pages_enqueued(), 3);
        assert_eq!(f.len(), 3);
    }

    #[test]
    fn request_ceiling_is_never_exceeded() {
        let mut f = Frontier::new(&budget(4, 100), 5);
        let mut granted = 0;
        for _ in 0..20 {
            if f.take_request() {
                granted += 1;
            }
        }
        assert_eq!(granted, 4);
        assert!(!f.can_request());
    }
}
