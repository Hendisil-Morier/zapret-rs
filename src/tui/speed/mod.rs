//! Tab 4 before/after speed comparison state, background runner, and renderer.

/// Before/after Speed Test Tab 4 table and status card renderer.
pub mod render;
/// Tab 4 speed comparison background runner (`stop -> probe -> start -> settle -> probe`).
pub mod runner;
/// Tab 4 model: before/after speed comparison state, targets, and delta helpers.
pub mod state;

/// Re-exported Tab 4 speed comparison model types and helpers.
pub use state::{
    Change, Side, SpeedPhase, SpeedRow, SpeedState, build_scoped_targets, build_targets, compare,
    describe_sample, effective_speed_domains,
};
