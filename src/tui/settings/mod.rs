//! Tab 7 centralized Settings state, option specs, actions, and renderer.

/// Tab 7 side-effectful `config.toml` save, reload, `$EDITOR`, and mouse helpers.
pub mod actions;
/// Centralized Settings Tab 7 (`config.toml`, theme, keybinds) widget renderer.
pub mod render;
/// Declarative Tab 7 option descriptors unifying render, edit, reset, hint, and copy behavior.
pub(crate) mod specs;
/// Interactive Tab 7 (`Settings`) configuration, theme preset, and keybind remapper.
pub mod state;

/// Re-exported Tab 7 state types.
pub use state::{SettingRow, SettingsFocus, SettingsTabState};
