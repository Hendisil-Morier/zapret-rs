//! Tab 6 Auto Hostlist & Blacklist state, side-effectful operations, and renderer.

/// Side-effectful Tab 6 Domain Manager mutations, exclude transfers, and daemon reloads.
pub(crate) mod ops;
/// Auto Hostlist & Blacklist Tab 6 panel renderer.
pub mod render;
/// Tab 6 interactive Domain Manager selection, filtering, and keyboard/mouse navigation.
pub mod state;

/// Re-exported Tab 6 state types and offline helpers.
pub use state::{
    HostlistFocus, HostlistTabState, delete_selected_hostlist_offline, move_selected_hostlist_offline,
    toggle_autohostlist_debug_offline,
};
