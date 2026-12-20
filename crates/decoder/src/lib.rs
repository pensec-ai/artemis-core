//! Pipeline-style encode/decode/hash utility. Pure local compute — no network,
//! no async.

pub mod op;
pub mod ops;
pub mod pipeline;
pub mod registry;
pub mod smart;

pub use op::{Args, Direction, Directions, OpError, OpInfo};
pub use pipeline::{run_one, Pipeline, RunResult, Step, StepOutput};
pub use registry::{list as list_ops, lookup};
pub use smart::{smart_decode, SmartResult};
