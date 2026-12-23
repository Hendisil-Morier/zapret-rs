//! Daemon lifecycle orchestration, detached background launch, and systemd integration for Tab 2.

/// Stop-then-start daemon cycle behind the Tab 2 restart key.
pub mod cycle;
/// Detached background `nfqws2` and `systemd` daemon launcher for persistent Tab 2 starts.
pub mod launch;
/// Systemd unit management and journal failure diagnostics for `zapret-rs.service`.
pub mod systemd;
