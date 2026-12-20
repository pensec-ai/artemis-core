use crate::apply::apply;
use crate::grep::{CompiledGrep, GrepConfig, GrepError};
use crate::payloads::PayloadSet;
use crate::positions::{parse, ParseError};
use crate::processor::{ProcessError, ProcessorChain, ProcessorConfig};
use crate::store::{
    payload_preview, AttackState, IntruderRow, IntruderRowDetail, IntruderStore, RunningAttack,
};
use crate::substitution::{substitutions, BuildError, ProcessedSubstitutions};
use crate::AttackType;
use anyhow::{anyhow, Result};
use artemis_core::{SessionId, ToolSource};
use artemis_sendengine::{SendEngine, SendRequest};
use bytes::Bytes;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const DEFAULT_CONCURRENCY: usize = 10;
const MIN_CONCURRENCY: usize = 1;
const MAX_CONCURRENCY: usize = 256;
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Everything a launch call needs to define an attack. `raw_template`
/// MUST still contain the `§...§` markers — we parse them here so the
/// UI can send back exactly what the user sees in the editor.
#[derive(Debug, Clone, Default)]
pub struct AttackConfig {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub raw_template: Bytes,
    /// Bytes sent after the template as they are. Never scanned for `§`, so a
    /// binary body that happens to contain the marker bytes stays intact.
    pub opaque_body: Bytes,
    pub attack_type: AttackType,
    pub payload_sets: Vec<PayloadSet>,
    pub concurrency: Option<usize>,
    pub timeout_ms: Option<u64>,
    /// When true (the typical case), rewrite the request's
    /// `Content-Length` header to match the body length *after*
    /// payload substitution. Without this, growing or shrinking the
    /// payload silently breaks framing — backends either truncate the
    /// body or hang waiting for bytes that never arrive. Disable only
    /// when you're deliberately fuzzing the header itself.
    pub auto_content_length: bool,
    /// Payload processors. Each entry transforms the
    /// substituted payload before it hits the wire (URL-encode, base64,
    /// hash, regex-replace, skip-if-matches, …). Empty = identity.
    #[allow(clippy::redundant_field_names)]
    pub processor_configs: Vec<ProcessorConfig>,
    /// Grep match + extract per response. `None` means no
    /// grep work; `Some(_)` configures one match rule and up to 8
    /// extract columns.
    pub grep_config: Option<GrepConfig>,
}

#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    #[error("parse markers: {0}")]
    Parse(#[from] ParseError),
    #[error("configure attack: {0}")]
    Build(#[from] BuildError),
    #[error("compile processor chain: {0}")]
    Processor(#[from] ProcessError),
    #[error("compile grep rules: {0}")]
    Grep(#[from] GrepError),
    #[error("no payload positions in template")]
    NoPositions,
}

/// Kick off an attack. Returns the new attack id + estimated request count
/// (None for unbounded iterators). Spawns the driver on the current runtime.
pub fn launch(
    store: Arc<IntruderStore>,
    engine: SendEngine,
    cfg: AttackConfig,
) -> Result<(SessionId, Option<u64>), LaunchError> {
    start(store, engine, cfg, false)
}

/// [`launch`] for an attack started by Arti or an MCP client.
pub fn launch_from_tool(
    store: Arc<IntruderStore>,
    engine: SendEngine,
    cfg: AttackConfig,
) -> Result<(SessionId, Option<u64>), LaunchError> {
    start(store, engine, cfg, true)
}

fn start(
    store: Arc<IntruderStore>,
    engine: SendEngine,
    cfg: AttackConfig,
    from_tool: bool,
) -> Result<(SessionId, Option<u64>), LaunchError> {
    let mut parsed = parse(&cfg.raw_template)?;
    if !cfg.opaque_body.is_empty() {
        parsed.template = [&parsed.template[..], &cfg.opaque_body[..]].concat().into();
    }
    if parsed.positions.is_empty() {
        return Err(LaunchError::NoPositions);
    }
    let n_pos = parsed.positions.len();

    let raw_subs = substitutions(cfg.attack_type, cfg.payload_sets.clone(), n_pos)?;
    let estimate = raw_subs.estimate;

    // Compile processor chain and grep up-front: invalid regex is an
    // attack-config error and should be surfaced before the driver runs.
    let chain = ProcessorChain::from_configs(&cfg.processor_configs)?;
    let chain_arc = if chain.is_empty() {
        None
    } else {
        Some(Arc::new(chain))
    };
    let subs = ProcessedSubstitutions::new(raw_subs, chain_arc);

    let compiled_grep = match cfg.grep_config.as_ref() {
        Some(gc) => Some(Arc::new(CompiledGrep::compile(gc)?)),
        None => None,
    };
    let extracted_columns: Vec<String> = compiled_grep
        .as_ref()
        .map(|g| g.extract_names())
        .unwrap_or_default();

    let attack_id = SessionId::new();
    let cancel = CancellationToken::new();
    let mut attack = RunningAttack::with_extracted_columns(
        attack_id,
        cfg.attack_type,
        cancel.clone(),
        estimate,
        extracted_columns,
    );
    attack.target = format!("{}://{}:{}", cfg.scheme, cfg.host, cfg.port);
    attack.from_tool = from_tool;
    let attack = Arc::new(attack);
    store.insert(attack.clone());

    let concurrency = cfg
        .concurrency
        .unwrap_or(DEFAULT_CONCURRENCY)
        .clamp(MIN_CONCURRENCY, MAX_CONCURRENCY);
    let timeout = Duration::from_millis(cfg.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS));

    let driver = Driver {
        attack: attack.clone(),
        engine,
        scheme: cfg.scheme,
        host: cfg.host,
        port: cfg.port,
        template: parsed.template,
        positions: parsed.positions,
        subs,
        concurrency,
        timeout,
        auto_content_length: cfg.auto_content_length,
        grep: compiled_grep,
    };
    tokio::spawn(driver.run(cancel));

    Ok((attack_id, estimate))
}

struct Driver {
    attack: Arc<RunningAttack>,
    engine: SendEngine,
    scheme: String,
    host: String,
    port: u16,
    template: Bytes,
    positions: Vec<std::ops::Range<usize>>,
    subs: ProcessedSubstitutions,
    concurrency: usize,
    timeout: Duration,
    auto_content_length: bool,
    grep: Option<Arc<CompiledGrep>>,
}

impl Driver {
    async fn run(mut self, cancel: CancellationToken) {
        let sem = Arc::new(Semaphore::new(self.concurrency));
        let mut seq: u64 = 0;
        let mut failed = false;
        let mut in_flight: Vec<tokio::task::JoinHandle<()>> = Vec::new();

        loop {
            if cancel.is_cancelled() {
                break;
            }
            let values = match self.subs.next() {
                Some(Ok(v)) => v,
                Some(Err(e)) => {
                    let msg = e.to_string();
                    *self.attack.error.lock() = Some(msg);
                    failed = true;
                    break;
                }
                None => break,
            };
            seq += 1;

            // Acquire a permit, but bail out immediately if cancelled while
            // waiting (don't start a fresh request the user doesn't want).
            let permit = tokio::select! {
                _ = cancel.cancelled() => break,
                r = sem.clone().acquire_owned() => match r {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };

            let this_seq = seq;
            let this_values = values;
            let template = self.template.clone();
            let positions = self.positions.clone();
            let engine = self.engine.clone();
            let attack = self.attack.clone();
            let scheme = self.scheme.clone();
            let host = self.host.clone();
            let port = self.port;
            let timeout = self.timeout;
            let auto_cl = self.auto_content_length;
            let this_attack_id = attack.attack_id;
            let grep = self.grep.clone();
            let extract_count = attack.extracted_columns.len();

            let handle = tokio::spawn(async move {
                let wire = apply(&template, &positions, &this_values);
                // *Always* normalise LF→CRLF. The raw template comes
                // from an HTML `<textarea>` in the UI, which strips `\r`
                // silently — so without this step we'd push malformed
                // HTTP onto the wire and servers would either 400 with
                // "request aborted" or truncate the body.
                let wire = crate::apply::normalise_head_line_endings(&wire);
                // Default-on safety net: keep `Content-Length` accurate
                // after the substitution. Without this, growing payloads
                // (e.g. `1` → `100`) silently break framing even when
                // the wire is otherwise well-formed.
                let wire = if auto_cl {
                    crate::apply::recompute_content_length(&wire)
                } else {
                    wire
                };
                let req = SendRequest {
                    scheme: scheme.clone(),
                    host: host.clone(),
                    port,
                    raw: wire.clone(),
                    timeout,
                    source: ToolSource::Intruder {
                        session: this_attack_id,
                    },
                    session_rule: None,
                };
                let preview = payload_preview(&this_values, 80);
                let result = engine.send(req).await;
                let (row, detail) = match result {
                    Ok(resp) => {
                        let status = resp.status;
                        let resp_bytes = resp.raw;
                        let readable = with_decoded_body(&resp_bytes);
                        let grep_out = match grep.as_ref() {
                            Some(g) => g.run(&readable),
                            None => crate::grep::GrepOutput {
                                matched: false,
                                extracted: vec![None; extract_count],
                            },
                        };
                        let row = IntruderRow {
                            seq: this_seq,
                            payload_preview: preview,
                            status,
                            response_length: resp_bytes.len() as u64,
                            latency_ms: resp.latency_ms,
                            error: None,
                            grep_matched: grep_out.matched,
                            extracted: grep_out.extracted,
                        };
                        let detail = IntruderRowDetail {
                            seq: this_seq,
                            request: String::from_utf8_lossy(&wire).to_string(),
                            response: String::from_utf8_lossy(&readable).to_string(),
                            request_size: wire.len(),
                            response_size: resp_bytes.len(),
                        };
                        (row, detail)
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let row = IntruderRow {
                            seq: this_seq,
                            payload_preview: preview,
                            status: 0,
                            response_length: 0,
                            latency_ms: 0,
                            error: Some(msg.clone()),
                            grep_matched: false,
                            extracted: vec![None; extract_count],
                        };
                        let detail = IntruderRowDetail {
                            seq: this_seq,
                            request: String::from_utf8_lossy(&wire).to_string(),
                            response: format!("send failed: {msg}"),
                            request_size: wire.len(),
                            response_size: 0,
                        };
                        (row, detail)
                    }
                };
                attack.push_row(row, detail);
                drop(permit); // explicit: keeps the permit alive until send completes
            });
            in_flight.push(handle);

            // Keep the in-flight vec from growing unbounded on long attacks.
            // We only need to retain non-complete handles so the driver can
            // `.await` them at the end; finished ones are dropped.
            in_flight.retain(|h| !h.is_finished());
        }

        // Wait for the last in-flight batch to drain so the final `state`
        // flip to Done faithfully means "we're done".
        for h in in_flight {
            let _ = h.await;
        }

        let final_state = if failed {
            AttackState::Failed
        } else if cancel.is_cancelled() {
            AttackState::Cancelled
        } else {
            AttackState::Done
        };
        self.attack.finish(final_state);
    }
}

/// The response with its head as received and its body decoded, for grep rules
/// and display.
fn with_decoded_body(raw: &[u8]) -> Vec<u8> {
    let head = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |p| p + 4);
    let mut out = raw[..head].to_vec();
    if head < raw.len() {
        out.extend(artemis_core::decoded_body(raw));
    }
    out
}

/// Convenience for callers that already built the parsed template +
/// positions themselves (notably: tests).
pub async fn drain_to_completion(
    store: Arc<IntruderStore>,
    engine: SendEngine,
    cfg: AttackConfig,
) -> Result<SessionId> {
    let (id, _estimate) = launch(store.clone(), engine, cfg).map_err(|e| anyhow!(e.to_string()))?;
    // Yield until the attack's state flips off Running.
    loop {
        {
            let attack = store.get(id).expect("attack in store");
            let state = *attack.state.lock();
            if state != AttackState::Running {
                return Ok(id);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
