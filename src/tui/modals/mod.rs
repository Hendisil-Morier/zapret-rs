//! Floating centered authentication, confirmation, and plain-text prompt modals.

/// Centered floating modal popup for capability grants, `sudo` auth, and confirmations.
pub mod auth;
/// Centered plain-text input modal for Blacklist, Auto Hostlist, and Web UI actions.
pub mod prompt;

/// Re-exported auth/confirmation modal state, key result, purpose enum, and renderer.
pub use auth::{AuthModal, ModalKeyResult, ModalPurpose, draw_auth_modal};
/// Re-exported prompt modal state, key result, kind enum, and renderer.
pub use prompt::{PromptKeyResult, PromptKind, PromptModal, draw_prompt_modal};
