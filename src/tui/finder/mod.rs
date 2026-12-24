//! Tab 1 Strategy Finder network targeting, specs, state, key handling, and renderers.

/// Strategy Finder form navigation, field activation, text editing, and key handlers.
pub(crate) mod keys;
/// Active network targeting and `circular` failover TOML rendering helpers for Tab 1 Finder.
pub mod net;
/// Strategy Finder Tab 1 panel widgets.
pub mod render;
/// Centered Tab 1 `Result Detail` modal overlay widget.
pub(crate) mod render_detail;
/// Strategy Finder Tab 1 setup-form widgets and horizontal text window helpers.
pub(crate) mod render_form;
/// Declarative Tab 1 Strategy Finder row specifications unifying labels, styles, hints, and edits.
pub mod specs;
/// Strategy Finder form config, scan events, and hover state methods for `AppState`.
pub mod state;

/// Re-exported Tab 1 active network targeting and circular TOML rendering helpers.
pub use net::{discover_active_network_label, render_finder_scan_toml, resolve_finder_network_target};
