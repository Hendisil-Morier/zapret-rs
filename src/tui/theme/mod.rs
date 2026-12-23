//! Color theme palette presets, TOML/CLI theme overrides, and shared `ratatui` widget chrome.

/// Theme-driven panel builders, `[key]` badge styling, log tagging, and syntax highlighters.
pub mod chrome;
/// Configurable color themes, hex parsing, and `theme.toml` persistence.
pub mod config;
/// Built-in TUI `Theme` struct and vivid color palette presets.
pub mod presets;

/// Re-exported panel, badge, highlight, modal shell, and banner chrome helpers.
pub use chrome::*;
/// Re-exported configurable `Theme` struct and override/resolution helpers.
pub use config::Theme;
