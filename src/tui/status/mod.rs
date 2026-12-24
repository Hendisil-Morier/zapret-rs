//! Tab 5 operational component status checks, background probe, debug report, and renderer.

/// Tab 5 operational health checks for privileges, driver, Lua, `curl`, config, and IPC.
pub mod check;
/// Plain-text diagnostic report exporter (`zapret-rs-debug.txt`) bound to `[d]` on Tab 5.
pub mod debug_report;
/// Tab 5 (`Status`) health-check refresh and keyboard navigation handlers for `AppState`.
pub(crate) mod keys;
/// Background worker executing slow external Tab 5 status probes off the UI thread.
pub mod probe;
/// Operational component Status Tab 5 table and detail renderer.
pub mod render;
