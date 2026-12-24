//! Centralized `config.toml` loading, recursive import merging, sparse saving, and TOML splicing.

/// Centralized `~/.config/zapret-rs/config.toml` loader, writer, and startup option resolver.
pub mod app_config;
/// Unprivileged `$VISUAL`/`$EDITOR` launcher and starter TOML builder for Tab 3.
pub mod editor;
/// Recursive `import` / `imports` resolution and TOML table deep-merging for `config.toml`.
pub mod import;
/// Config & Diagnostics Tab 3 panel widgets.
pub mod render;
/// Sparse diff-only `config.toml` serializer and comment-preserving updater.
pub mod save;
/// Comment-preserving TOML preamble and section splicing helpers.
pub mod toml_splice;

/// Re-exported centralized app configuration loader, root options, persistent Finder prefs, and startup types.
pub use app_config::{AppRootOptions, FinderPrefs, ResolvedAppConfig};
