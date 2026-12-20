//! Payload sources used to fill marked positions: a literal list of lines, and
//! a numeric range with optional `printf`-style format. New sources can be
//! added as `PayloadSet` variants without touching the attack iterator.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// A payload source. `iter()` returns a **fresh** iterator each time;
/// that matters for Sniper (we re-walk the same set for every position)
/// and for re-running attacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadSet {
    /// Explicit list of payloads. Pasted by the user; one per line in the UI.
    List { values: Vec<String> },
    /// `start..=end` stepped by `step`, optionally rendered through `format`
    /// (e.g. `"%05d"` → zero-padded width-5). If `format` is empty we just
    /// emit the decimal representation.
    NumericRange {
        start: i64,
        end: i64,
        #[serde(default = "default_step")]
        step: i64,
        #[serde(default)]
        format: String,
    },
}

fn default_step() -> i64 {
    1
}

impl PayloadSet {
    /// Yields payloads for this set. A `List` walks its `values` in order;
    /// a `NumericRange` walks start..=end stepping by `step` (or the
    /// opposite direction if `step` is negative and end < start).
    pub fn iter(&self) -> Box<dyn Iterator<Item = Bytes> + Send + '_> {
        match self {
            PayloadSet::List { values } => {
                Box::new(values.iter().map(|s| Bytes::from(s.clone().into_bytes())))
            }
            PayloadSet::NumericRange {
                start,
                end,
                step,
                format,
            } => Box::new(NumericIter::new(*start, *end, *step, format.clone())),
        }
    }

    /// Best-effort length hint for UI progress bars. `NumericRange` is
    /// exact; `List` is exact too. A future `RecursiveGrep` variant would
    /// return `None` because its size depends on streaming responses.
    pub fn len_hint(&self) -> Option<u64> {
        match self {
            PayloadSet::List { values } => Some(values.len() as u64),
            PayloadSet::NumericRange {
                start, end, step, ..
            } => numeric_len(*start, *end, *step),
        }
    }
}

fn numeric_len(start: i64, end: i64, step: i64) -> Option<u64> {
    if step == 0 {
        return None;
    }
    if (step > 0 && start > end) || (step < 0 && start < end) {
        return Some(0);
    }
    let span = (end - start).unsigned_abs();
    let step_abs = step.unsigned_abs();
    Some(span / step_abs + 1)
}

struct NumericIter {
    next: i64,
    end: i64,
    step: i64,
    format: String,
    exhausted: bool,
}

impl NumericIter {
    fn new(start: i64, end: i64, step: i64, format: String) -> Self {
        let exhausted = step == 0 || (step > 0 && start > end) || (step < 0 && start < end);
        Self {
            next: start,
            end,
            step,
            format,
            exhausted,
        }
    }
}

impl Iterator for NumericIter {
    type Item = Bytes;

    fn next(&mut self) -> Option<Bytes> {
        if self.exhausted {
            return None;
        }
        let v = self.next;
        // Check whether *this* iteration was the last one before bumping.
        let (reached, overflow) = self.next.overflowing_add(self.step);
        // Last iteration if we overflowed, overshot the end (positive step), or undershot it (negative step).
        let done = overflow
            || (self.step > 0 && reached > self.end)
            || (self.step < 0 && reached < self.end);
        if done {
            self.exhausted = true;
        } else {
            self.next = reached;
        }
        let rendered = if self.format.is_empty() {
            v.to_string()
        } else {
            format_numeric(&self.format, v)
        };
        Some(Bytes::from(rendered.into_bytes()))
    }
}

/// Very small subset of `printf` format strings: `%d`, `%0Nd` for
/// zero-padded width-N decimals, and `%x` / `%X` for hex. Anything else
/// falls back to plain decimal so users never get a formatting surprise.
fn format_numeric(fmt: &str, v: i64) -> String {
    // Fast path: the common "%0Nd" case.
    if let Some(rest) = fmt.strip_prefix("%0") {
        if let Some(digits) = rest.strip_suffix('d') {
            if let Ok(width) = digits.parse::<usize>() {
                return format!("{:0>width$}", v, width = width);
            }
        }
    }
    match fmt {
        "%d" => v.to_string(),
        "%x" => format!("{:x}", v),
        "%X" => format!("{:X}", v),
        _ => v.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_yields_in_order() {
        let p = PayloadSet::List {
            values: vec!["a".into(), "b".into(), "c".into()],
        };
        let out: Vec<_> = p.iter().collect();
        assert_eq!(out.len(), 3);
        assert_eq!(&out[0][..], b"a");
        assert_eq!(&out[2][..], b"c");
        assert_eq!(p.len_hint(), Some(3));
    }

    #[test]
    fn numeric_range_ascending() {
        let p = PayloadSet::NumericRange {
            start: 1,
            end: 4,
            step: 1,
            format: String::new(),
        };
        let out: Vec<_> = p
            .iter()
            .map(|b| String::from_utf8(b.to_vec()).unwrap())
            .collect();
        assert_eq!(out, vec!["1", "2", "3", "4"]);
        assert_eq!(p.len_hint(), Some(4));
    }

    #[test]
    fn numeric_range_descending() {
        let p = PayloadSet::NumericRange {
            start: 5,
            end: 1,
            step: -2,
            format: String::new(),
        };
        let out: Vec<_> = p
            .iter()
            .map(|b| String::from_utf8(b.to_vec()).unwrap())
            .collect();
        assert_eq!(out, vec!["5", "3", "1"]);
        assert_eq!(p.len_hint(), Some(3));
    }

    #[test]
    fn numeric_range_zero_pad_format() {
        let p = PayloadSet::NumericRange {
            start: 1,
            end: 3,
            step: 1,
            format: "%03d".into(),
        };
        let out: Vec<_> = p
            .iter()
            .map(|b| String::from_utf8(b.to_vec()).unwrap())
            .collect();
        assert_eq!(out, vec!["001", "002", "003"]);
    }

    #[test]
    fn empty_numeric_range_is_empty() {
        let p = PayloadSet::NumericRange {
            start: 10,
            end: 1,
            step: 1, // wrong direction
            format: String::new(),
        };
        assert_eq!(p.iter().count(), 0);
        assert_eq!(p.len_hint(), Some(0));
    }
}
