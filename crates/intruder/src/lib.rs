use serde::{Deserialize, Serialize};

pub mod apply;
pub mod attack;
pub mod grep;
pub mod payloads;
pub mod positions;
pub mod processor;
pub mod store;
pub mod substitution;

pub use attack::{launch, launch_from_tool, AttackConfig, LaunchError};
pub use grep::{CompiledGrep, ExtractRule, GrepConfig, GrepError, MatchRule, Scope};
pub use payloads::PayloadSet;
pub use processor::{
    test_processor, B64Flavour, HashAlgo, ProcessError, ProcessorChain, ProcessorConfig,
    ProcessorTestResult,
};
pub use store::{
    AttackState, AttackStatus, IntruderRow, IntruderRowDetail, IntruderStore, RunningAttack,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AttackType {
    #[default]
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}
