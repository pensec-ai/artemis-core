//! In-memory result store, one `AttackState` per running attack. Results live
//! in RAM: the last `RESULT_CAP` rows, and the newest requests and responses up
//! to `BODY_BUDGET` bytes.
//!
//! The grep fields on [`IntruderRow`] (`grep_matched`, `extracted`) and the
//! per-attack `extracted_columns` list default empty, so attacks launched
//! without a [`crate::GrepConfig`] keep the original row shape and existing
//! serde consumers don't see new keys.

use crate::AttackType;
use artemis_core::SessionId;
use bytes::Bytes;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tokio_util::sync::CancellationToken;

/// Result rows kept per attack. The results table keeps the same number.
const RESULT_CAP: usize = 100_000;

/// Bytes of request and response text kept per attack.
const BODY_BUDGET: usize = 256 * 1024 * 1024;

/// Requests and responses by row, oldest dropped first once over budget.
#[derive(Default)]
struct RowBodies {
    by_seq: BTreeMap<u64, IntruderRowDetail>,
    bytes: usize,
}

impl RowBodies {
    fn insert(&mut self, detail: IntruderRowDetail, budget: usize) {
        self.bytes += detail.stored_bytes();
        self.by_seq.insert(detail.seq, detail);
        while self.bytes > budget && self.by_seq.len() > 1 {
            let Some((_, oldest)) = self.by_seq.pop_first() else {
                break;
            };
            self.bytes -= oldest.stored_bytes();
        }
    }

    fn remove(&mut self, seq: u64) {
        if let Some(d) = self.by_seq.remove(&seq) {
            self.bytes -= d.stored_bytes();
        }
    }
}

/// Public summary of an attack's progress. Mirrored to the UI verbatim.
#[derive(Debug, Clone, Serialize)]
pub struct AttackStatus {
    pub attack_id: SessionId,
    pub state: AttackState,
    pub sent: u64,
    pub total: Option<u64>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub attack_type: AttackType,
    /// Scheme, host and port the attack sends to.
    pub target: String,
    /// Started by Arti or an MCP client rather than from the Intruder tab.
    pub from_tool: bool,
    /// Names of the grep extract columns the UI should render. Empty when
    /// the attack was launched without a grep config.
    pub extracted_columns: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackState {
    Running,
    Done,
    Cancelled,
    Failed,
}

/// One completed request inside an attack run.
#[derive(Debug, Clone, Serialize)]
pub struct IntruderRow {
    /// 1-indexed sequence number in the attack. Stable across the attack's
    /// lifetime — useful for row-click drilldown.
    pub seq: u64,
    pub payload_preview: String,
    /// HTTP status code; 0 if the request never produced one (connect
    /// failure, TLS error, timeout).
    pub status: u16,
    pub response_length: u64,
    pub latency_ms: u32,
    pub error: Option<String>,
    /// Whether the configured `grep` match rule fired on the response.
    /// `false` when no match rule is configured.
    #[serde(default)]
    pub grep_matched: bool,
    /// One entry per `grep.extract_rule`, in the same order as the
    /// `extracted_columns` published on the running attack. `None` means
    /// the rule didn't match this response. Empty when grep is unset.
    #[serde(default)]
    pub extracted: Vec<Option<String>>,
}

/// Heavier detail for a single row — used by the "click row → show
/// request/response" drilldown. Stored separately so the cheap
/// streaming list doesn't carry multi-KB payloads.
#[derive(Debug, Clone, Serialize)]
pub struct IntruderRowDetail {
    pub seq: u64,
    pub request: String,
    pub response: String,
    pub request_size: usize,
    pub response_size: usize,
}

impl IntruderRowDetail {
    fn stored_bytes(&self) -> usize {
        self.request.len() + self.response.len()
    }
}

/// Per-attack runtime state. Held inside `IntruderStore` under an Arc so
/// the Tauri commands (read) and the driver task (write) can share it.
pub struct RunningAttack {
    pub attack_id: SessionId,
    pub attack_type: AttackType,
    pub target: String,
    pub from_tool: bool,
    pub started: Instant,
    pub cancel: CancellationToken,
    pub sent: AtomicU64,
    pub total: Option<u64>,
    pub rows: Mutex<VecDeque<IntruderRow>>,
    /// Rows dropped from the front of `rows`. Changes only under its lock.
    evicted: AtomicU64,
    row_bodies: Mutex<RowBodies>,
    pub state: Mutex<AttackState>,
    pub error: Mutex<Option<String>>,
    /// Run time, fixed once the attack stops.
    finished_ms: Mutex<Option<u64>>,
    /// Names of the grep extract columns, in the same order as
    /// `IntruderRow.extracted`. Empty when no grep rules are configured.
    /// Surfaced to the UI so the results table can render the right
    /// dynamic column headers.
    pub extracted_columns: Vec<String>,
}

impl RunningAttack {
    pub fn new(
        attack_id: SessionId,
        attack_type: AttackType,
        cancel: CancellationToken,
        total: Option<u64>,
    ) -> Self {
        Self::with_extracted_columns(attack_id, attack_type, cancel, total, Vec::new())
    }

    pub fn with_extracted_columns(
        attack_id: SessionId,
        attack_type: AttackType,
        cancel: CancellationToken,
        total: Option<u64>,
        extracted_columns: Vec<String>,
    ) -> Self {
        Self {
            attack_id,
            attack_type,
            target: String::new(),
            from_tool: false,
            started: Instant::now(),
            cancel,
            sent: AtomicU64::new(0),
            total,
            rows: Mutex::new(VecDeque::new()),
            evicted: AtomicU64::new(0),
            row_bodies: Mutex::new(RowBodies::default()),
            state: Mutex::new(AttackState::Running),
            error: Mutex::new(None),
            finished_ms: Mutex::new(None),
            extracted_columns,
        }
    }

    pub fn push_row(&self, row: IntruderRow, detail: IntruderRowDetail) {
        self.row_bodies.lock().insert(detail, BODY_BUDGET);
        {
            let mut rows = self.rows.lock();
            if rows.len() >= RESULT_CAP {
                if let Some(dropped) = rows.pop_front() {
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                    self.row_bodies.lock().remove(dropped.seq);
                }
            }
            rows.push_back(row);
        }
        self.sent.fetch_add(1, Ordering::Release);
    }

    fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Record the state the attack stopped in.
    pub fn finish(&self, state: AttackState) {
        self.finished_ms.lock().get_or_insert(self.elapsed_ms());
        *self.state.lock() = state;
    }

    pub fn snapshot(&self) -> AttackStatus {
        AttackStatus {
            attack_id: self.attack_id,
            state: *self.state.lock(),
            sent: self.sent.load(Ordering::Acquire),
            total: self.total,
            elapsed_ms: self.finished_ms.lock().unwrap_or_else(|| self.elapsed_ms()),
            error: self.error.lock().clone(),
            attack_type: self.attack_type,
            target: self.target.clone(),
            from_tool: self.from_tool,
            extracted_columns: self.extracted_columns.clone(),
        }
    }

    pub fn results_page(&self, offset: usize, limit: usize) -> Vec<IntruderRow> {
        let rows = self.rows.lock();
        rows.iter().skip(offset).take(limit).cloned().collect()
    }

    /// Rows added since `cursor`, and the cursor for the next call. Start at 0.
    pub fn rows_since(&self, cursor: u64) -> (Vec<IntruderRow>, u64) {
        let rows = self.rows.lock();
        let evicted = self.evicted.load(Ordering::Relaxed);
        let skip = cursor.saturating_sub(evicted) as usize;
        let new = rows.iter().skip(skip).cloned().collect();
        (new, evicted + rows.len() as u64)
    }

    pub fn row_detail(&self, seq: u64) -> Option<IntruderRowDetail> {
        self.row_bodies.lock().by_seq.get(&seq).cloned()
    }
}

/// Holder for every attack ever launched in this process. Indexed by
/// `SessionId` (a UUID newtype). Cleared on app shutdown; there's no
/// persistence in v1.
#[derive(Default)]
pub struct IntruderStore {
    attacks: Mutex<HashMap<SessionId, Arc<RunningAttack>>>,
    on_launch: OnceLock<LaunchHook>,
}

type LaunchHook = Box<dyn Fn(Arc<RunningAttack>) + Send + Sync>;

impl IntruderStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Call `hook` with every attack launched from now on, whoever starts it.
    /// Only the first hook is kept.
    pub fn on_launch(&self, hook: impl Fn(Arc<RunningAttack>) + Send + Sync + 'static) {
        let _ = self.on_launch.set(Box::new(hook));
    }

    pub fn insert(&self, attack: Arc<RunningAttack>) {
        self.attacks.lock().insert(attack.attack_id, attack.clone());
        if let Some(hook) = self.on_launch.get() {
            hook(attack);
        }
    }

    pub fn get(&self, id: SessionId) -> Option<Arc<RunningAttack>> {
        self.attacks.lock().get(&id).cloned()
    }

    pub fn cancel(&self, id: SessionId) -> bool {
        if let Some(a) = self.get(id) {
            a.cancel.cancel();
            let running = *a.state.lock() == AttackState::Running;
            if running {
                a.finish(AttackState::Cancelled);
            }
            true
        } else {
            false
        }
    }
}

/// Utility for short payload previews in the live table. Truncates at
/// `max` characters; replaces control chars with `·` so multi-position
/// previews are readable in a monospace grid. Positions without a payload are
/// blank.
pub fn payload_preview(values: &[Option<Bytes>], max: usize) -> String {
    let joined = values
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_deref().unwrap_or_default()).to_string())
        .collect::<Vec<_>>()
        .join(" | ");
    let cleaned: String = joined
        .chars()
        .map(|c| if c.is_control() { '·' } else { c })
        .collect();
    if cleaned.chars().count() <= max {
        cleaned
    } else {
        let mut cut: String = cleaned.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_caps_at_result_cap() {
        let a = Arc::new(RunningAttack::new(
            SessionId(uuid::Uuid::nil()),
            AttackType::Sniper,
            CancellationToken::new(),
            None,
        ));
        for i in 0..(RESULT_CAP + 50) {
            a.push_row(
                IntruderRow {
                    seq: i as u64,
                    payload_preview: "".into(),
                    status: 200,
                    response_length: 0,
                    latency_ms: 0,
                    error: None,
                    grep_matched: false,
                    extracted: vec![],
                },
                IntruderRowDetail {
                    seq: i as u64,
                    request: "".into(),
                    response: "".into(),
                    request_size: 0,
                    response_size: 0,
                },
            );
        }
        assert_eq!(a.rows.lock().len(), RESULT_CAP);
        // Earliest 50 rows evicted: row 0 no longer exists, row 50 does.
        assert!(a.row_detail(0).is_none());
        assert!(a.row_detail(50).is_some());
        assert_eq!(a.sent.load(Ordering::Acquire), (RESULT_CAP + 50) as u64);

        // Streaming carries on past the cap.
        let total = (RESULT_CAP + 50) as u64;
        let (new, next) = a.rows_since(total - 3);
        assert_eq!(
            new.iter().map(|r| r.seq).collect::<Vec<_>>(),
            [total - 3, total - 2, total - 1]
        );
        assert_eq!(next, total);
        assert!(a.rows_since(next).0.is_empty());
        assert_eq!(a.rows_since(10).0.len(), RESULT_CAP);
    }

    #[test]
    fn oldest_bodies_are_dropped_over_budget() {
        let detail = |seq| IntruderRowDetail {
            seq,
            request: "r".repeat(10),
            response: "s".repeat(30),
            request_size: 10,
            response_size: 30,
        };
        let mut bodies = RowBodies::default();
        for seq in 1..=4 {
            bodies.insert(detail(seq), 100);
        }
        assert_eq!(bodies.by_seq.keys().copied().collect::<Vec<_>>(), [3, 4]);
        assert_eq!(bodies.bytes, 80);
        bodies.remove(3);
        assert_eq!(bodies.bytes, 40);
        // A single oversized exchange is still kept.
        bodies.insert(detail(5), 10);
        assert_eq!(bodies.by_seq.keys().copied().collect::<Vec<_>>(), [5]);
    }

    #[test]
    fn payload_preview_truncates_long_input() {
        let v = vec![Some(Bytes::from("a".repeat(100)))];
        let p = payload_preview(&v, 10);
        // `…` is U+2026; UTF-8 3 bytes. We bound the char count, not the
        // byte length, because lossless truncation can't really hit a
        // byte target without clipping in the middle of a grapheme.
        assert_eq!(p.chars().count(), 10);
        assert!(p.ends_with('…'));
    }

    #[test]
    fn payload_preview_cuts_between_characters() {
        // Control bytes become a two-byte `·`; the leading `a` shifts the
        // two-byte characters onto odd offsets.
        for text in [format!("a{}", "é".repeat(100)), "\u{1}".repeat(100)] {
            for max in [79, 80] {
                let p = payload_preview(&[Some(Bytes::from(text.clone()))], max);
                assert_eq!(p.chars().count(), max);
                assert!(p.ends_with('…'));
            }
        }
    }

    #[test]
    fn elapsed_time_stops_with_the_attack() {
        let a = RunningAttack::new(
            SessionId(uuid::Uuid::nil()),
            AttackType::Sniper,
            CancellationToken::new(),
            None,
        );
        a.finish(AttackState::Done);
        let at_finish = a.snapshot().elapsed_ms;
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(a.snapshot().elapsed_ms, at_finish);
    }

    #[test]
    fn payload_preview_joins_multiple_positions() {
        let v = ["alpha", "beta"].map(|s| Some(Bytes::from(s)));
        let p = payload_preview(&v, 50);
        assert_eq!(p, "alpha | beta");
    }
}
