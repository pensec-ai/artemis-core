//! Wordlist-driven content discovery: path and vhost brute force.
//!
//! All traffic goes through [`SendEngine`], so the hard scope gate and (later)
//! the shared per-host limiter apply here too. Both modes calibrate a baseline
//! first — two probes for paths/hosts that almost certainly do not exist — then
//! classify each candidate by comparing its status, length and wording against
//! that baseline. This suppresses "soft 404s": servers that answer `200 OK`
//! with a generic page for everything.

use crate::{Discovered, DiscoverySource};
use artemis_core::{ExchangeId, SessionId, ToolSource};
use artemis_history::{IngestHandle, IngestRecord};
use artemis_sendengine::{SendEngine, SendRequest, SendResponse};
use bytes::Bytes;
use rand::Rng;
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

/// Per-request timeout for discovery probes.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// A response signature's length is considered unchanged from the baseline
/// when it differs by no more than this many bytes — soft-404 pages often
/// echo the requested path, so their length wobbles a little per request.
const LENGTH_TOLERANCE: usize = 48;

/// Which brute force to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryMode {
    /// Vary the path: `GET base/word` (+ extensions).
    Path,
    /// Vary the `Host:` header against a fixed origin.
    Vhost,
}

/// Inputs to a discovery run.
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Base URL (its origin is the brute-force target; its path is the prefix).
    pub base: String,
    /// Wordlist entries (path segments, or host labels in vhost mode).
    pub words: Vec<String>,
    /// Optional path extensions to also try, e.g. `[".php", ".bak"]` (path
    /// mode only). An empty list means "bare word only".
    pub extensions: Vec<String>,
    /// Per-host concurrency hint (reserved; the current loop is sequential to
    /// stay polite — the shared limiter from plan 07 will own this).
    pub concurrency: u32,
    /// Which brute force to run.
    pub mode: DiscoveryMode,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            base: String::new(),
            words: Vec::new(),
            extensions: Vec::new(),
            concurrency: 1,
            mode: DiscoveryMode::Path,
        }
    }
}

/// What a probe response looks like, with echoes of the probed name removed.
#[derive(Debug, Clone)]
struct Signature {
    status: u16,
    len: usize,
    /// Word counts of the body.
    words: HashMap<String, usize>,
}

impl Signature {
    /// `probed` is the path segment or host that was requested.
    fn new(status: u16, body: &[u8], probed: &str) -> Self {
        let text = String::from_utf8_lossy(body);
        let text = if probed.is_empty() {
            text.into_owned()
        } else {
            text.replace(probed, "")
        };
        let mut words = HashMap::new();
        for word in text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
        {
            *words.entry(word.to_string()).or_default() += 1;
        }
        Self {
            status,
            len: text.len(),
            words,
        }
    }

    fn word_count(&self) -> usize {
        self.words.values().sum()
    }

    /// Words (with multiplicity) that both responses contain.
    fn shared_words(&self, other: &HashMap<String, usize>) -> HashMap<String, usize> {
        self.words
            .iter()
            .filter_map(|(w, n)| other.get(w).map(|m| (w.clone(), *n.min(m))))
            .collect()
    }
}

/// The target's "not found" response, learned from two bogus probes. Words that
/// differ between the two (timestamps, tokens) are expected to vary.
#[derive(Debug, Clone)]
struct Baseline {
    first: Signature,
    stable: HashMap<String, usize>,
    volatile: usize,
}

impl Baseline {
    fn new(first: Signature, second: &Signature) -> Self {
        let stable = first.shared_words(&second.words);
        let volatile = first
            .word_count()
            .max(second.word_count())
            .saturating_sub(stable.values().sum());
        Self {
            first,
            stable,
            volatile,
        }
    }

    /// Whether `resp` looks like the same "not found" class as this baseline.
    fn matches(&self, resp: &Signature) -> bool {
        if resp.status != self.first.status || resp.len.abs_diff(self.first.len) > LENGTH_TOLERANCE
        {
            return false;
        }
        let stable: usize = self.stable.values().sum();
        let shared: usize = resp.shared_words(&self.stable).values().sum();
        let slack = stable / 20;
        stable - shared <= slack && resp.word_count() - shared <= self.volatile + slack
    }
}

/// The content-discovery engine.
pub struct Discovery {
    engine: SendEngine,
    ingest: Option<IngestHandle>,
}

impl Discovery {
    /// A discovery engine without history persistence.
    pub fn new(engine: SendEngine) -> Self {
        Self {
            engine,
            ingest: None,
        }
    }

    /// A discovery engine that records every probe into history.
    pub fn with_ingest(engine: SendEngine, ingest: IngestHandle) -> Self {
        Self {
            engine,
            ingest: Some(ingest),
        }
    }

    /// Run a discovery pass, returning the hits as [`Discovered`] seeds.
    pub async fn run(
        &self,
        config: DiscoveryConfig,
        session: Option<SessionId>,
    ) -> anyhow::Result<Vec<Discovered>> {
        let session = session.unwrap_or_default();
        match config.mode {
            DiscoveryMode::Path => self.run_path(config, session).await,
            DiscoveryMode::Vhost => self.run_vhost(config, session).await,
        }
    }

    async fn run_path(
        &self,
        config: DiscoveryConfig,
        session: SessionId,
    ) -> anyhow::Result<Vec<Discovered>> {
        let base = Url::parse(&config.base)?;

        // Calibrate: probe random paths that should not exist.
        let mut bogus = Vec::new();
        for _ in 0..2 {
            let token = random_token();
            let url = join_path(&base, &token)?;
            bogus.push(self.probe(&url, &token, session).await);
        }
        let baseline = baseline_of(bogus)?;

        let mut hits = Vec::new();
        for word in &config.words {
            // Build the list of candidate paths: the bare word plus each
            // extension variant.
            let mut candidates = vec![word.clone()];
            for ext in &config.extensions {
                candidates.push(format!("{word}{ext}"));
            }
            for cand in candidates {
                let Ok(url) = join_path(&base, &cand) else {
                    continue;
                };
                let Ok(resp) = self.probe(&url, &cand, session).await else {
                    continue;
                };
                if !baseline.matches(&resp) && is_interesting(resp.status) {
                    hits.push(Discovered {
                        url: url.to_string(),
                        method: "GET".into(),
                        via: DiscoverySource::Wordlist,
                        params: Vec::new(),
                        body_template: None,
                        depth: 0,
                        exchange_id: None,
                    });
                }
            }
        }
        Ok(hits)
    }

    /// Vhost mode: hold the origin fixed and vary the `Host:` header across the
    /// wordlist, diffing each response against a baseline for a random host.
    ///
    /// This is a best-effort implementation: it varies the `Host` header on
    /// requests to the configured origin and surfaces hosts whose response
    /// signature differs from the random-host baseline. It does not perform DNS
    /// or TLS-SNI pinning.
    async fn run_vhost(
        &self,
        config: DiscoveryConfig,
        session: SessionId,
    ) -> anyhow::Result<Vec<Discovered>> {
        let base = Url::parse(&config.base)?;
        let base_host = base.host_str().unwrap_or("").to_string();

        let mut bogus = Vec::new();
        for _ in 0..2 {
            let host = format!("{}.{}", random_token(), base_host);
            bogus.push(self.probe_with_host(&base, &host, &host, session).await);
        }
        let baseline = baseline_of(bogus)?;

        let mut hits = Vec::new();
        for word in &config.words {
            let vhost = if word.contains('.') {
                word.clone()
            } else {
                format!("{word}.{base_host}")
            };
            let Ok(resp) = self.probe_with_host(&base, &vhost, &vhost, session).await else {
                continue;
            };
            if !baseline.matches(&resp) && is_interesting(resp.status) {
                hits.push(Discovered {
                    url: base.to_string(),
                    method: "GET".into(),
                    via: DiscoverySource::Wordlist,
                    params: vec![format!("vhost:{vhost}")],
                    body_template: None,
                    depth: 0,
                    exchange_id: None,
                });
            }
        }
        Ok(hits)
    }

    /// Probe `url` and return its signature. `probed` is the name under test.
    async fn probe(
        &self,
        url: &Url,
        probed: &str,
        session: SessionId,
    ) -> anyhow::Result<Signature> {
        let host = host_of(url)?;
        self.probe_with_host(url, &host, probed, session).await
    }

    /// Send a `GET` for `url` using `host_header` as the `Host:` value and
    /// return its signature, recording the exchange if an ingest handle is set.
    async fn probe_with_host(
        &self,
        url: &Url,
        host_header: &str,
        probed: &str,
        session: SessionId,
    ) -> anyhow::Result<Signature> {
        let connect_host = host_of(url)?;
        let port = url.port_or_known_default().unwrap_or(80);
        let scheme = url.scheme().to_string();
        let raw = build_probe_request(url, host_header);

        let req = SendRequest {
            scheme: scheme.clone(),
            host: connect_host.clone(),
            port,
            raw: raw.clone(),
            timeout: PROBE_TIMEOUT,
            source: ToolSource::Crawler { session },
            session_rule: None,
        };
        let resp = self.engine.send(req).await?;
        self.record(url, &connect_host, port, &scheme, &raw, &resp, session);

        Ok(Signature::new(resp.status, &body(&resp.raw), probed))
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        url: &Url,
        host: &str,
        port: u16,
        scheme: &str,
        raw_req: &Bytes,
        resp: &SendResponse,
        session: SessionId,
    ) {
        let Some(ingest) = &self.ingest else { return };
        let mut path = url.path().to_string();
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }
        let _ = ingest.submit(IngestRecord {
            id: ExchangeId::new(),
            ts: time::OffsetDateTime::now_utc(),
            method: "GET".into(),
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            path,
            request_body: raw_req.clone(),
            status_code: Some(resp.status),
            response_body: resp.raw.clone(),
            latency_ms: Some(resp.latency_ms),
            tool_source: format!("crawler:{session}"),
            ..Default::default()
        });
    }
}

/// Join a path segment onto a base URL's path, keeping any base prefix.
fn join_path(base: &Url, seg: &str) -> anyhow::Result<Url> {
    let mut base_path = base.path().trim_end_matches('/').to_string();
    base_path.push('/');
    base_path.push_str(seg.trim_start_matches('/'));
    let mut u = base.clone();
    u.set_path(&base_path);
    u.set_query(None);
    u.set_fragment(None);
    Ok(u)
}

/// Build a `GET` probe with an explicit `Host:` header (for vhost mode the
/// header may differ from the connect host).
fn build_probe_request(url: &Url, host_header: &str) -> Bytes {
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    let port = url.port();
    let host_value = match port {
        Some(p) => format!("{host_header}:{p}"),
        None => host_header.to_string(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_value}\r\nUser-Agent: artemis-crawler/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    Bytes::from(req.into_bytes())
}

/// The decoded response body.
fn body(raw: &[u8]) -> Vec<u8> {
    let (decoded, _) = artemis_history::decode_http_blob(raw);
    match decoded.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => decoded[p + 4..].to_vec(),
        None => decoded.to_vec(),
    }
}

fn host_of(url: &Url) -> anyhow::Result<String> {
    url.host_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("{url} has no host"))
}

/// Build a baseline from the bogus probes that got an answer. Without one no
/// response can be classified, so the first failure is the run's error.
fn baseline_of(probes: Vec<anyhow::Result<Signature>>) -> anyhow::Result<Baseline> {
    let mut answered = Vec::new();
    let mut failure = None;
    for probe in probes {
        match probe {
            Ok(signature) => answered.push(signature),
            Err(e) => failure = failure.or(Some(e)),
        }
    }
    match (answered.first(), answered.last()) {
        (Some(first), Some(last)) => Ok(Baseline::new(first.clone(), last)),
        _ => Err(failure.unwrap_or_else(|| anyhow::anyhow!("no response from the target"))),
    }
}

/// A status worth reporting as a hit. 404 and the baseline's own status are
/// filtered by the baseline comparison; here we additionally drop other
/// clear "nothing here" codes.
fn is_interesting(status: u16) -> bool {
    !matches!(status, 404 | 400 | 410)
}

/// A random lowercase-hex token for baseline probes — long enough that it is
/// vanishingly unlikely to collide with a real path or vhost.
fn random_token() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 12] = rng.gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(status: u16, body: &str, probed: &str) -> Signature {
        Signature::new(status, body.as_bytes(), probed)
    }

    #[test]
    fn baseline_match_tolerates_small_length_drift() {
        let body = "-".repeat(1000);
        let b = baseline_of(vec![Ok(page(200, &body, ""))]).unwrap();
        let drifted = |n: usize| page(200, &format!("{body}{}", "-".repeat(n)), "");
        assert!(b.matches(&drifted(0)));
        assert!(b.matches(&drifted(LENGTH_TOLERANCE)));
        assert!(!b.matches(&drifted(LENGTH_TOLERANCE + 1)));
        assert!(!b.matches(&page(301, &body, "")));
    }

    #[test]
    fn baseline_ignores_echoed_names_and_volatile_words() {
        let soft404 = |name: &str, csrf: &str| {
            page(
                200,
                &format!("<h1>Not found</h1><p>No page {name}</p><i>{csrf}</i>"),
                name,
            )
        };
        let b = baseline_of(vec![Ok(soft404("a1b2", "k1")), Ok(soft404("c3d4", "k2"))]).unwrap();
        assert!(b.matches(&soft404("user-settings", "k3")));
    }

    #[test]
    fn same_length_page_with_other_words_is_not_the_baseline() {
        let b = baseline_of(vec![Ok(page(200, "<title>Not found</title>", "x"))]).unwrap();
        assert!(!b.matches(&page(200, "<title>About us.</title>", "about")));
    }

    #[test]
    fn join_path_keeps_base_prefix() {
        let base = Url::parse("http://h/app/").unwrap();
        assert_eq!(join_path(&base, "admin").unwrap().path(), "/app/admin");
        let base2 = Url::parse("http://h").unwrap();
        assert_eq!(join_path(&base2, "/admin").unwrap().path(), "/admin");
    }

    #[test]
    fn interesting_filters_not_found() {
        assert!(is_interesting(200));
        assert!(is_interesting(301));
        assert!(is_interesting(403));
        assert!(!is_interesting(404));
    }
}
