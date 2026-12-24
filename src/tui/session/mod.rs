//! Terminal session RAII guard, event loop, worker ticking, and seamless re-exec snapshot.

/// Frame loop helpers for background worker ticking and batched input event draining.
pub(crate) mod loop_tick;
/// Serializable form and config snapshot preserved across seamless `exec()` restarts.
pub(crate) mod reexec;
/// Terminal lifecycle, `sudo`-safe suspend/resume, and worker coordination loop.
pub mod runner;
/// Terminal alternate-screen session RAII guard and unprivileged `$EDITOR` launcher.
pub mod terminal;

/// Re-exported TUI runner entry point and startup options.
pub use runner::{TuiOptions, run_tui};
