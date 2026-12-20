//! Iterator factories for each of the four attack types. Each yields a [`Row`]
//! of exactly `n_pos` elements.
//!
//! Cluster Bomb is the Cartesian product of the sets — three 10k-element sets
//! is 10¹², which must never be materialised. `ClusterBombIter` is an odometer
//! (carry counters per set): O(1) memory, O(n_pos) work per yield. The
//! processor wrapper preserves that laziness — `skip-if-matches` rows are
//! skipped by advancing the inner iterator, never by materialising the product.

use crate::payloads::PayloadSet;
use crate::processor::{ProcessError, ProcessorChain};
use crate::AttackType;
use bytes::Bytes;
use std::sync::Arc;

/// One value per position. `None` keeps the text marked in the template.
pub type Row = Vec<Option<Bytes>>;

pub struct Substitutions {
    inner: Box<dyn Iterator<Item = Row> + Send>,
    pub estimate: Option<u64>,
}

impl std::fmt::Debug for Substitutions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Substitutions")
            .field("estimate", &self.estimate)
            .finish_non_exhaustive()
    }
}

impl Iterator for Substitutions {
    type Item = Row;
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

/// Substitution iterator wrapped in a processor pipeline. If the chain returns
/// `None` for any position in a row, the whole row is skipped.
pub struct ProcessedSubstitutions {
    inner: Substitutions,
    chain: Option<Arc<ProcessorChain>>,
}

impl ProcessedSubstitutions {
    pub fn new(inner: Substitutions, chain: Option<Arc<ProcessorChain>>) -> Self {
        // Treat an empty chain the same as None — saves a tiny amount of work
        // per row and avoids cluttering the hot path.
        let chain = chain.filter(|c| !c.is_empty());
        Self { inner, chain }
    }

    pub fn estimate(&self) -> Option<u64> {
        self.inner.estimate
    }
}

impl Iterator for ProcessedSubstitutions {
    type Item = Result<Row, ProcessError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let row = self.inner.next()?;
            let chain = match &self.chain {
                Some(c) => c,
                None => return Some(Ok(row)),
            };
            let mut out: Row = Vec::with_capacity(row.len());
            let mut skip = false;
            for v in row {
                let Some(payload) = v else {
                    out.push(None);
                    continue;
                };
                match chain.process(payload) {
                    Ok(Some(b)) => out.push(Some(b)),
                    Ok(None) => {
                        skip = true;
                        break;
                    }
                    Err(e) => return Some(Err(e)),
                }
            }
            if skip {
                continue;
            }
            return Some(Ok(out));
        }
    }
}

/// Build the substitution iterator for an attack configuration.
///
/// * `n_pos` is the number of `§…§` markers in the cleaned template.
/// * For **Sniper** + **Battering Ram** we expect `sets.len() == 1`.
/// * For **Pitchfork** + **Cluster Bomb** we expect `sets.len() == n_pos`.
pub fn substitutions(
    attack: AttackType,
    sets: Vec<PayloadSet>,
    n_pos: usize,
) -> Result<Substitutions, BuildError> {
    match attack {
        AttackType::Sniper => build_sniper(sets, n_pos),
        AttackType::BatteringRam => build_battering_ram(sets, n_pos),
        AttackType::Pitchfork => build_pitchfork(sets, n_pos),
        AttackType::ClusterBomb => build_cluster_bomb(sets, n_pos),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("no positions to fill")]
    NoPositions,
    #[error("attack type `{attack:?}` expects exactly 1 payload set, got {got}")]
    NeedOneSet { attack: AttackType, got: usize },
    #[error(
        "attack type `{attack:?}` expects {expected} payload sets (one per position), got {got}"
    )]
    NeedOnePerPosition {
        attack: AttackType,
        expected: usize,
        got: usize,
    },
}

/// Sniper: sweep one payload set through each position individually.
/// All other positions keep their original text.
fn build_sniper(sets: Vec<PayloadSet>, n_pos: usize) -> Result<Substitutions, BuildError> {
    if n_pos == 0 {
        return Err(BuildError::NoPositions);
    }
    if sets.len() != 1 {
        return Err(BuildError::NeedOneSet {
            attack: AttackType::Sniper,
            got: sets.len(),
        });
    }
    let len_hint = sets[0].len_hint();
    let estimate = len_hint.map(|n| n * n_pos as u64);
    let sets_rc = std::sync::Arc::new(sets);
    let inner = (0..n_pos).flat_map(move |pos| {
        let sets_rc = sets_rc.clone();
        sets_rc.clone()[0]
            .iter()
            .map(move |payload| {
                let mut row = vec![None; n_pos];
                row[pos] = Some(payload);
                row
            })
            .collect::<Vec<_>>()
            .into_iter()
    });
    Ok(Substitutions {
        inner: Box::new(inner),
        estimate,
    })
}

/// Battering Ram: same payload stuffed into every position.
fn build_battering_ram(sets: Vec<PayloadSet>, n_pos: usize) -> Result<Substitutions, BuildError> {
    if n_pos == 0 {
        return Err(BuildError::NoPositions);
    }
    if sets.len() != 1 {
        return Err(BuildError::NeedOneSet {
            attack: AttackType::BatteringRam,
            got: sets.len(),
        });
    }
    let estimate = sets[0].len_hint();
    let sets_rc = std::sync::Arc::new(sets);
    let inner = sets_rc.clone()[0]
        .iter()
        .map(move |payload| vec![Some(payload); n_pos])
        .collect::<Vec<_>>()
        .into_iter();
    Ok(Substitutions {
        inner: Box::new(inner),
        estimate,
    })
}

/// Pitchfork: N sets zipped in lockstep. Stops at the shortest set.
fn build_pitchfork(sets: Vec<PayloadSet>, n_pos: usize) -> Result<Substitutions, BuildError> {
    if n_pos == 0 {
        return Err(BuildError::NoPositions);
    }
    if sets.len() != n_pos {
        return Err(BuildError::NeedOnePerPosition {
            attack: AttackType::Pitchfork,
            expected: n_pos,
            got: sets.len(),
        });
    }
    let estimate = sets.iter().filter_map(|s| s.len_hint()).min();
    // Materialise each column into a Vec because `PayloadSet::iter()` borrows
    // from the set; zipping N borrowed iterators with different lifetimes is a
    // lifetime headache that's not worth it for Pitchfork — the use case is
    // "paste ~100 usernames + passwords", not millions of rows.
    let columns: Vec<Vec<Bytes>> = sets.iter().map(|s| s.iter().collect()).collect();
    let min_len = columns.iter().map(|c| c.len()).min().unwrap_or(0);
    let inner = (0..min_len).map(move |i| columns.iter().map(|c| Some(c[i].clone())).collect());
    Ok(Substitutions {
        inner: Box::new(inner),
        estimate,
    })
}

/// Cluster Bomb: Cartesian product. Lazy odometer — NEVER materialise.
fn build_cluster_bomb(sets: Vec<PayloadSet>, n_pos: usize) -> Result<Substitutions, BuildError> {
    if n_pos == 0 {
        return Err(BuildError::NoPositions);
    }
    if sets.len() != n_pos {
        return Err(BuildError::NeedOnePerPosition {
            attack: AttackType::ClusterBomb,
            expected: n_pos,
            got: sets.len(),
        });
    }
    // Estimate is the product of per-set hints. If any set is unbounded
    // (a future RecursiveGrep variant), the estimate is None.
    let estimate = sets
        .iter()
        .map(|s| s.len_hint())
        .try_fold(1u64, |acc, hint| hint.and_then(|n| acc.checked_mul(n)));
    // We still need per-column materialisation (for cheap indexed access),
    // but we do NOT compute the full product — that's what the odometer
    // does on-demand.
    let columns: Vec<Vec<Bytes>> = sets.iter().map(|s| s.iter().collect()).collect();
    let any_empty = columns.iter().any(|c| c.is_empty());
    let inner: Box<dyn Iterator<Item = Row> + Send> = if any_empty {
        Box::new(std::iter::empty())
    } else {
        Box::new(ClusterBombIter::new(columns))
    };
    Ok(Substitutions { inner, estimate })
}

/// Odometer over a list of columns. Rightmost counter advances first —
/// that means adjacent yields usually differ only in the rightmost
/// position, which keeps the `apply` splice stable and mirrors how
/// humans read the product.
struct ClusterBombIter {
    columns: Vec<Vec<Bytes>>,
    counters: Vec<usize>,
    done: bool,
}

impl ClusterBombIter {
    fn new(columns: Vec<Vec<Bytes>>) -> Self {
        let n = columns.len();
        Self {
            columns,
            counters: vec![0; n],
            done: false,
        }
    }
}

impl Iterator for ClusterBombIter {
    type Item = Row;
    fn next(&mut self) -> Option<Row> {
        if self.done {
            return None;
        }
        let row: Row = self
            .counters
            .iter()
            .zip(self.columns.iter())
            .map(|(&i, col)| Some(col[i].clone()))
            .collect();
        // Increment with carry from the rightmost column.
        let mut i = self.counters.len();
        while i > 0 {
            i -= 1;
            self.counters[i] += 1;
            if self.counters[i] < self.columns[i].len() {
                return Some(row);
            }
            self.counters[i] = 0;
            if i == 0 {
                // Overflow past the last column — we've finished, emit the
                // row we built *before* the overflow as the final yield.
                self.done = true;
            }
        }
        Some(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(vs: &[&str]) -> PayloadSet {
        PayloadSet::List {
            values: vs.iter().map(|s| (*s).into()).collect(),
        }
    }

    #[test]
    fn sniper_count_equals_positions_times_payloads() {
        let s = substitutions(AttackType::Sniper, vec![list(&["a", "b", "c"])], 2).unwrap();
        let rows: Vec<_> = s.collect();
        // 2 positions × 3 payloads = 6
        assert_eq!(rows.len(), 6);
        // First three rows vary position 0 and keep position 1.
        assert_eq!(rows[0], [Some(Bytes::from("a")), None]);
        assert_eq!(rows[1], [Some(Bytes::from("b")), None]);
        // Next three rows vary position 1 and keep position 0.
        assert_eq!(rows[3], [None, Some(Bytes::from("a"))]);
    }

    #[test]
    fn battering_ram_uses_same_payload_in_all_positions() {
        let s = substitutions(AttackType::BatteringRam, vec![list(&["x", "y"])], 3).unwrap();
        let rows: Vec<_> = s.collect();
        assert_eq!(rows.len(), 2);
        // Every position of each row is the same bytes.
        for row in &rows {
            let first = &row[0];
            for v in row {
                assert!(v.is_some());
                assert_eq!(v, first);
            }
        }
    }

    #[test]
    fn pitchfork_zips_and_stops_at_min_length() {
        let s = substitutions(
            AttackType::Pitchfork,
            vec![list(&["u1", "u2", "u3"]), list(&["p1", "p2"])],
            2,
        )
        .unwrap();
        let rows: Vec<_> = s.collect();
        // min(3, 2) = 2
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], [Some(Bytes::from("u1")), Some(Bytes::from("p1"))]);
        assert_eq!(rows[1], [Some(Bytes::from("u2")), Some(Bytes::from("p2"))]);
    }

    #[test]
    fn cluster_bomb_is_cartesian() {
        let s = substitutions(
            AttackType::ClusterBomb,
            vec![list(&["a", "b"]), list(&["1", "2", "3"])],
            2,
        )
        .unwrap();
        assert_eq!(s.estimate, Some(6));
        let rows: Vec<_> = s.collect();
        assert_eq!(rows.len(), 6);
        assert!(rows.contains(&vec![Some(Bytes::from("a")), Some(Bytes::from("1"))]));
        assert!(rows.contains(&vec![Some(Bytes::from("b")), Some(Bytes::from("3"))]));
    }

    #[test]
    fn cluster_bomb_is_lazy() {
        // Three 10k-element sets = 10^12 combinations. Just `.take(5)` —
        // if the iterator were eager this would allocate a teratbyte and
        // OOM the test runner.
        let big = PayloadSet::NumericRange {
            start: 0,
            end: 9_999,
            step: 1,
            format: String::new(),
        };
        let s = substitutions(
            AttackType::ClusterBomb,
            vec![big.clone(), big.clone(), big],
            3,
        )
        .unwrap();
        let sample: Vec<_> = s.take(5).collect();
        assert_eq!(sample.len(), 5);
    }

    #[test]
    fn sniper_with_wrong_set_count_errors() {
        let err =
            substitutions(AttackType::Sniper, vec![list(&["a"]), list(&["b"])], 2).unwrap_err();
        assert!(matches!(err, BuildError::NeedOneSet { .. }));
    }

    #[test]
    fn pitchfork_needing_one_set_per_position() {
        let err = substitutions(AttackType::Pitchfork, vec![list(&["a"])], 2).unwrap_err();
        assert!(matches!(
            err,
            BuildError::NeedOnePerPosition {
                expected: 2,
                got: 1,
                ..
            }
        ));
    }

    #[test]
    fn cluster_bomb_with_empty_set_is_empty() {
        let s = substitutions(AttackType::ClusterBomb, vec![list(&[]), list(&["a"])], 2).unwrap();
        assert_eq!(s.count(), 0);
    }
}
