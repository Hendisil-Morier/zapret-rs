//! Contextual TUI hint catalog, runtime dwell/visibility state, focus mapping, and popup renderer.

/// Contextual TUI hint catalog embedded from `config/hints.toml` with optional user overrides.
pub mod catalog;
/// Active focus-to-hint resolution and `AppState` contextual hint lifecycle methods.
pub mod context;
/// Runtime contextual hint dwell/visibility state and `[hints]` `config.toml` preferences.
pub mod state;
/// Edge-aware floating contextual hint overlay renderer and synchronized mouse chip clicks.
pub(crate) mod ui;

/// Re-exported contextual hint catalog types, identifiers, and keybind placeholder resolver.
pub use catalog::{
    DEFAULT_HINTS_TOML, HintCatalog, HintEntry, HintId, default_hints_override_path, resolve_key_placeholders,
};
/// Re-exported contextual hint focus mapper helper.
pub use context::active_hint_id;
/// Re-exported runtime contextual hint visibility state and `[hints]` config schema.
pub use state::{DEFAULT_HINT_DWELL_MS, HintState, HintsMode, HintsPrefs};
