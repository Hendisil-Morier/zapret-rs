//! Tab 5 (`Status`) health-check refresh and keyboard navigation handlers.

/// Keyboard events handled on Tab 5 (`Status`).
use crossterm::event::KeyEvent;

/// Floating DNS confirmation modal opened when applying a DNS preset (`a`).
use crate::tui::modals::auth::{AuthModal, ModalPurpose};
/// Mutable top-level TUI state updated by Tab 5 actions.
use crate::tui::state::AppState;
/// Action result returned to the TUI event loop.
use crate::tui::types::AppAction;

impl AppState
{
    /// Re-runs all Tab 5 operational health checks and clamps the selected row index.
    pub fn refresh_status_checks(&mut self)
    {
        let (checks, new_cache) = crate::tui::status::check::collect_component_statuses_with_cache(self);
        self.status
            .checks = checks;
        if self
            .status
            .probe_cache
            .is_none()
            && let Some(cache) = new_cache
        {
            self.status
                .probe_cache = Some(cache);
        }
        if !self
            .status
            .checks
            .is_empty()
        {
            self.status
                .selected = self
                .status
                .selected
                .min(
                    self.status
                        .checks
                        .len()
                        - 1,
                );
        }
        else
        {
            self.status
                .selected = 0;
        }
    }

    /// Handles navigation and action keys on Tab 5 (`Status`).
    pub(crate) fn handle_status_key(&mut self, key: KeyEvent) -> AppAction
    {
        let len = self
            .status
            .checks
            .len();
        let nav = &self
            .keybinds
            .nav;
        let st = &self
            .keybinds
            .status;
        if len > 0
            && nav
                .up
                .contains(key)
        {
            self.status
                .selected = self
                .status
                .selected
                .saturating_sub(1);
            self.status
                .hscroll = 0;
        }
        else if len > 0
            && nav
                .down
                .contains(key)
        {
            self.status
                .selected = (self
                .status
                .selected
                + 1)
            .min(len - 1);
            self.status
                .hscroll = 0;
        }
        else if nav
            .left
            .contains(key)
        {
            self.status
                .hscroll = self
                .status
                .hscroll
                .saturating_sub(4);
        }
        else if nav
            .right
            .contains(key)
        {
            let summary_len = self
                .status
                .checks
                .get(
                    self.status
                        .selected,
                )
                .map_or(0, |c| {
                    c.summary
                        .chars()
                        .count()
                });
            let cached_w = usize::from(
                self.status
                    .summary_width
                    .get(),
            );
            let view_w = if cached_w > 0 { cached_w } else { 24 };
            let max_hscroll = summary_len.saturating_sub(view_w);
            self.status
                .hscroll = self
                .status
                .hscroll
                .saturating_add(4)
                .min(max_hscroll);
        }
        else if nav
            .home
            .contains(key)
        {
            self.status
                .selected = 0;
            self.status
                .hscroll = 0;
        }
        else if st
            .refresh
            .contains(key)
        {
            self.status
                .probe_cache = None;
            if self
                .status
                .bg_probe_available
            {
                self.status
                    .refresh_pending = true;
            }
            self.refresh_status_checks();
            self.status_banner = "Refreshed operational component checks.".to_owned();
        }
        else if st
            .export_debug
            .contains(key)
        {
            self.status_banner = match crate::tui::status::debug_report::export_debug_report(self)
            {
                Ok(path) => format!("Exported debug report to {}", path.display()),
                Err(err) => format!("Debug export failed: {err}"),
            };
        }
        else if st
            .next_dns
            .contains(key)
        {
            self.status
                .dns_preset = self
                .status
                .dns_preset
                .next();
            let apply_key = self
                .keybinds
                .status
                .apply_dns
                .primary_label();
            self.refresh_status_checks();
            self.status_banner = format!(
                "DNS preset: {} (press '{}' to apply)",
                self.status
                    .dns_preset
                    .label(),
                apply_key
            );
        }
        else if st
            .apply_dns
            .contains(key)
        {
            self.modal = Some(AuthModal::confirm(
                ModalPurpose::ConfirmApplyDns,
                self.status
                    .dns_preset
                    .command_preview(),
            ));
        }
        else if st
            .install
            .contains(key)
        {
            self.open_install_modal();
        }
        else if st
            .uninstall
            .contains(key)
        {
            self.open_uninstall_modal();
        }
        AppAction::None
    }
}
