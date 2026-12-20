//! FIPS 140-2 battery + spectral, autocorrelation, and compression tests.
//!
//! Each module exposes one `pub fn run(bits) -> TestResult` (or a similar
//! shape for the byte-stream tests). The aggregator in `lib.rs` calls them
//! all and rolls the results up into a `Verdict`.

pub mod autocorrelation;
pub mod compression;
pub mod long_runs;
pub mod monobit;
pub mod poker;
pub mod runs;
pub mod serial;
pub mod spectral;
