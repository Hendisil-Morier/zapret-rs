//! Host install/uninstall checklist options, elevation actions, and modal renderer.

/// Host install/uninstall target selection, CLI argument builders, and elevation helpers.
pub mod actions;
/// Centered floating checkbox/radio checklist modal renderer and layout for Tab 5 Install/Uninstall.
pub(crate) mod modal_ui;
/// Composable host install/uninstall checkbox/radio options and CLI flag builders.
pub mod options;
