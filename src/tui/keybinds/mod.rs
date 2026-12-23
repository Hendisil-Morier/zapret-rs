//! Keybinding primitive parser, remappable `[keybinds.*]` schema, and `?` help modal renderer.

/// Contextual `?` keybindings popup renderer — shows only bindings for the active tab.
pub mod help;
/// Complete remappable keymap schema (`[keybinds.*]`) spanning global chrome and every tab.
pub mod schema;
/// Keybinding primitive parser, matcher, and TOML single/array codec.
pub mod spec;

/// Re-exported contextual keybindings popup renderer.
pub use help::draw_keybinds_modal;
/// Re-exported root keymap schema struct.
pub use schema::Keybinds;
/// Re-exported keybinding primitive and list types.
pub use spec::{KeyBind, KeyList};
