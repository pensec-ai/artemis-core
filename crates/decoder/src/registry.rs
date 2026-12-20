//! Lazy-initialised registry of every `DecoderOp`. Lookup is O(n) at startup
//! once we build the `HashMap`; the per-call cost is a single hashmap probe.

use crate::op::{DecoderOp, OpInfo};
use crate::ops::all_ops;
use std::collections::HashMap;
use std::sync::OnceLock;

struct Registry {
    by_id: HashMap<&'static str, Box<dyn DecoderOp>>,
}

static REGISTRY: OnceLock<Registry> = OnceLock::new();

fn registry() -> &'static Registry {
    REGISTRY.get_or_init(|| {
        let mut by_id: HashMap<&'static str, Box<dyn DecoderOp>> = HashMap::new();
        for op in all_ops() {
            by_id.insert(op.id(), op);
        }
        Registry { by_id }
    })
}

pub fn lookup(id: &str) -> Option<&'static dyn DecoderOp> {
    registry().by_id.get(id).map(|b| b.as_ref())
}

/// Stable order: matches `all_ops()` insertion order. Sorted by group only on
/// the frontend.
pub fn list() -> Vec<OpInfo> {
    all_ops().iter().map(|op| op.info()).collect()
}
