//! Monotonic boottime clock, scheduled timer pool, and `--intercept=0` loop runner.

/// Monotonic clock, scheduled timer pool, and non-intercepting loop runner.
pub mod pool;

/// Re-exported clock, timer pool, and standalone loop runner APIs.
pub use pool::{
    MIN_TIMER_PERIOD_MS, MonotonicTime, TimerEntry, TimerInfo, TimerPool, boottime_ms, boottime_now,
    boottime_secs, duration_until, run_no_intercept_callbacks,
};
