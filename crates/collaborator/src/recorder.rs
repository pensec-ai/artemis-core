//! Interaction ids are zero-padded decimals so lexicographic comparison
//! matches numeric order — that lets the poll cursor be a plain string
//! compare, both here and across the SQLite store.

use std::sync::Mutex;

use crate::{Interaction, InteractionKind};

/// Width of the zero-padded monotonic id. 20 digits holds any `u64`.
const ID_WIDTH: usize = 20;

/// Format a monotonic sequence number as a cursor-comparable id.
pub fn format_id(seq: u64) -> String {
    format!("{seq:0ID_WIDTH$}")
}

#[derive(Default)]
struct Inner {
    seq: u64,
    items: Vec<Interaction>,
}

/// A thread-safe, append-only interaction log.
#[derive(Default)]
pub struct Recorder {
    inner: Mutex<Inner>,
}

impl Recorder {
    /// A fresh, empty recorder.
    pub fn new() -> Self {
        Recorder::default()
    }

    /// Record an interaction, assigning it the next monotonic id. Returns
    /// the stored [`Interaction`] (with its id filled in).
    pub fn record(
        &self,
        cid: String,
        kind: InteractionKind,
        remote_addr: String,
        query: Option<String>,
        raw_request_b64: Option<String>,
    ) -> Interaction {
        let mut inner = self.inner.lock().expect("recorder mutex poisoned");
        inner.seq += 1;
        let interaction = Interaction {
            id: format_id(inner.seq),
            cid,
            kind,
            remote_addr,
            received_at: now(),
            query,
            raw_request_b64,
        };
        inner.items.push(interaction.clone());
        interaction
    }

    /// Interactions with an id strictly greater than `cursor` (an empty
    /// cursor returns everything), oldest first.
    pub fn since(&self, cursor: &str) -> Vec<Interaction> {
        let inner = self.inner.lock().expect("recorder mutex poisoned");
        inner
            .items
            .iter()
            .filter(|i| i.id.as_str() > cursor)
            .cloned()
            .collect()
    }

    /// Total number of recorded interactions.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("recorder mutex poisoned")
            .items
            .len()
    }

    /// Whether nothing has been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_monotonic_and_cursor_comparable() {
        let r = Recorder::new();
        let a = r.record(
            "c1".into(),
            InteractionKind::Dns,
            "1.1.1.1".into(),
            None,
            None,
        );
        let b = r.record(
            "c2".into(),
            InteractionKind::Http,
            "2.2.2.2".into(),
            None,
            None,
        );
        assert!(a.id < b.id);
        assert_eq!(r.len(), 2);
        // Everything after the first cursor is just `b`.
        let after = r.since(&a.id);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].cid, "c2");
        // Empty cursor returns all.
        assert_eq!(r.since("").len(), 2);
    }
}
