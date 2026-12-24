//! System clipboard I/O and context-aware TUI copy/paste helpers.

/// Context-aware TUI copy selection extraction and active-input paste handlers.
pub mod context;
/// System clipboard and terminal OSC 52 I/O helpers.
pub mod io;

/// Re-exported context-aware copy and paste helpers.
pub use context::{
    apply_paste_to_state, copy_context_selection, has_paste_target, paste_clipboard_into_state,
};
/// Re-exported clipboard read/write and sanitization helpers.
pub use io::{copy_to_clipboard, paste_from_clipboard, sanitize_paste_text};
