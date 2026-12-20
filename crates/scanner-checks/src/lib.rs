//! The concrete passive + active check implementations for the scanner, kept
//! separate from `artemis-scanner` (the engine). [`register_all`] is the single
//! wiring point the app calls at startup.

pub mod active;
pub mod passive;

use artemis_scanner::{ActiveRegistry, PassiveRegistry};

/// Register every built-in check onto the two registries. Called once at startup.
pub fn register_all(passive: &mut PassiveRegistry, active: &mut ActiveRegistry) {
    passive::register(passive);
    active::register(active);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_all_wires_without_panicking() {
        let mut p = PassiveRegistry::new();
        let mut a = ActiveRegistry::new();
        register_all(&mut p, &mut a);
        assert_eq!(p.len(), passive::COUNT);
        assert_eq!(a.len(), active::COUNT);
    }
}
