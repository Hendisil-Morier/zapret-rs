//! Mouse click hit-testing, modal handlers, and per-tab wheel/click dispatch.

/// Mouse click and scroll wheel hit-testing aligned to the `ratatui` panel layouts.
pub mod core;
/// Mouse click, button chip, outside-dismiss, and wheel handlers for centered modals.
pub(crate) mod modals;
/// Per-tab mouse click and wheel scroll handlers shared with [`core`].
pub(crate) mod tabs;

/// Re-exported mouse event entry point.
pub use core::handle_mouse_event;
