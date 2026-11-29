//! Active focus-to-[`HintId`] resolution and [`AppState`] contextual hint lifecycle methods.

/// Monotonic dwell-timer timestamp passed to [`crate::tui::HintState::poll`].
use std::time::Instant;

/// Keyboard event and `Esc` matching for active contextual hint popups.
use crossterm::event::{KeyCode, KeyEvent};
/// Bounding layout rectangles aligned with tab panel renderers.
use ratatui::layout::{Constraint, Direction, Layout, Rect};

/// Contextual hint catalog identifier enum.
use crate::tui::hints::HintId;
/// Application state queried for active tab, panel focus, modals, and text editors.
use crate::tui::state::AppState;
/// Navigation, action, tab-focus, and Tab 1 field enums.
use crate::tui::types::{ActiveTab, AppAction, FinderField, FinderFocus, FinderStatus};

/// Returns `true` while modal overlays, detail popups, active scans, or inline editors suppress hints.
pub(crate) fn is_hint_suppressed(state: &AppState) -> bool
{
    state
        .modal
        .is_some()
        || state
            .prompt_modal
            .is_some()
        || state.help_open
        || state
            .finder
            .result_detail_open
        || state
            .inspector
            .detail_open
        || state
            .finder
            .editing_text
        || state
            .inspector
            .filter_editing
        || state
            .hostlist
            .filter_editing
        || state
            .settings
            .capturing_rebind
        || state
            .settings
            .editing_option
        || (state.tab == ActiveTab::Finder
            && state
                .finder
                .status
                == FinderStatus::Scanning)
}

/// Maps a focused Tab 1 [`FinderField`] to its [`HintId`] in `config/hints.toml`.
const fn finder_field_hint_id(field: FinderField) -> HintId
{
    match field
    {
        FinderField::Domains => HintId::FinderDomains,
        FinderField::ProtoHttp => HintId::FinderProtoHttp,
        FinderField::ProtoTls12 => HintId::FinderProtoTls12,
        FinderField::ProtoTls13 => HintId::FinderProtoTls13,
        FinderField::ProtoHttp3 => HintId::FinderProtoHttp3,
        FinderField::IpMode => HintId::FinderIpMode,
        FinderField::Level => HintId::FinderLevel,
        FinderField::StopOnFirst => HintId::FinderStopOnFirst,
        FinderField::NoNft => HintId::FinderNoNft,
        FinderField::LuaDir => HintId::FinderLuaDir,
        FinderField::OutputPath => HintId::FinderOutputPath,
        FinderField::DomainScope => HintId::FinderDomainScope,
    }
}

/// Resolves the contextual [`HintId`] matching whatever field or panel currently has focus in `state`.
pub fn active_hint_id(state: &AppState) -> Option<HintId>
{
    match state.tab
    {
        ActiveTab::Finder => match state
            .focus
            .finder
        {
            FinderFocus::Setup => Some(finder_field_hint_id(state.focused_field())),
            FinderFocus::Results => Some(HintId::FinderResults),
            FinderFocus::Log => Some(HintId::FinderLog),
        },
        ActiveTab::Run
        | ActiveTab::Config
        | ActiveTab::Speed
        | ActiveTab::Status
        | ActiveTab::Hostlist
        | ActiveTab::Settings => None,
    }
}

/// Computes the focused row or panel anchor rectangle inside `body` matching tab renderers.
pub(crate) fn hint_anchor_rect(state: &AppState, body: Rect) -> Rect
{
    match state.tab
    {
        ActiveTab::Finder => finder_anchor_rect(state, body),
        ActiveTab::Run
        | ActiveTab::Config
        | ActiveTab::Speed
        | ActiveTab::Status
        | ActiveTab::Hostlist
        | ActiveTab::Settings => body,
    }
}

/// Maps Tab 1 Setup row or Results/Log panel into its layout bounding box inside `body`.
fn finder_anchor_rect(state: &AppState, body: Rect) -> Rect
{
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(body);
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Percentage(52), Constraint::Min(5)])
        .split(cols[1]);
    match state
        .focus
        .finder
    {
        FinderFocus::Setup =>
        {
            let row_y = (cols[0].y
                + 1
                + state
                    .finder
                    .focus_idx as u16)
                .min(
                    cols[0]
                        .bottom()
                        .saturating_sub(1),
                );
            Rect { x: cols[0].x, y: row_y, width: cols[0].width, height: 1 }
        }
        FinderFocus::Results => right[1],
        FinderFocus::Log => right[2],
    }
}

/// Returns an optional live state summary line tailored to `id` for popup display.
pub(crate) fn hint_live_note(state: &AppState, id: HintId) -> Option<String>
{
    match id
    {
        HintId::FinderNoNft => Some(
            if state
                .status
                .has_net_caps
            {
                "Status: capture privileges OK".to_owned()
            }
            else
            {
                "Status: missing capture privileges".to_owned()
            },
        ),
        HintId::FinderLuaDir => Some({
            let path = state
                .finder
                .lua_dir_input
                .trim();
            if path.is_empty()
            {
                "Status: bundled or auto-detected Lua".to_owned()
            }
            else if std::path::Path::new(path).is_dir()
            {
                format!("Status: directory exists ({path})")
            }
            else
            {
                format!("Status: directory missing ({path})")
            }
        }),
        HintId::FinderOutputPath => Some(
            if state
                .config
                .parsed_profiles
                .is_empty()
            {
                "Status: empty or unsaved nfqws2.toml".to_owned()
            }
            else
            {
                format!(
                    "Status: {} active profile(s)",
                    state
                        .config
                        .parsed_profiles
                        .len()
                )
            },
        ),
        HintId::SettingsHintsMode => Some(format!(
            "Current: {}{}",
            state
                .hints
                .prefs
                .mode
                .label(),
            if state
                .hints
                .session_muted
            {
                " (muted this session)"
            }
            else
            {
                ""
            }
        )),
        HintId::SettingsResetHints => Some(format!(
            "Permanently dismissed: {}",
            state
                .hints
                .prefs
                .dismissed
                .len()
        )),
        HintId::StatusDns => Some(format!(
            "Selected preset: {}",
            state
                .status
                .dns_preset
                .label()
        )),
        _ => None,
    }
}

impl AppState
{
    /// Resets the shared contextual hint popup dwell timer for the currently focused item.
    pub fn reset_hint(&mut self)
    {
        let target = active_hint_id(self);
        self.hints
            .reset_dwell(target, Instant::now());
    }

    /// Updates shared contextual hint dwell timing against current tab focus and modal suppression.
    pub fn poll_hint(&mut self, now: Instant)
    {
        let target = active_hint_id(self);
        let suppressed = is_hint_suppressed(self);
        self.hints
            .poll(target, suppressed, now);
    }

    /// Hides contextual hints for the remainder of this TUI session and explains how to restore them.
    pub fn dismiss_hint_for_session(&mut self)
    {
        self.hints
            .dismiss_for_session();
        let toggle_key = self
            .keybinds
            .global
            .toggle_hint
            .primary_label();
        self.status_banner = format!("Hints hidden for this session. Press '{toggle_key}' to show again.");
    }

    /// Permanently hides the active contextual hint in `[hints].dismissed` and reports its ID.
    pub fn dismiss_hint_forever(&mut self) -> Option<HintId>
    {
        let dismissed = self
            .hints
            .dismiss_current_forever()?;
        self.status_banner = format!("Hid hint '{}' permanently (restore in Settings).", dismissed.key());
        Some(dismissed)
    }

    /// Disables all contextual hints globally (`mode = "off"`) and updates the status banner.
    pub fn mute_all_hints_forever(&mut self)
    {
        self.hints
            .mute_all_forever();
        self.status_banner = "All contextual hints set to Off in config.toml.".to_owned();
    }

    /// Toggles the contextual hint popup for the current focus item via the global hotkey.
    pub fn toggle_hint(&mut self) -> bool
    {
        if is_hint_suppressed(self)
        {
            return false;
        }
        let target = active_hint_id(self);
        let opened = self
            .hints
            .toggle(target, Instant::now());
        if opened
        {
            self.dismiss_finder_hover();
        }
        opened
    }

    /// Handles `Esc`, permanent dismiss (`D`), or toggle key presses while a hint popup is visible.
    pub(crate) fn handle_active_hint_popup_key(&mut self, key: KeyEvent) -> Option<AppAction>
    {
        if !self
            .hints
            .visible
            || is_hint_suppressed(self)
        {
            return None;
        }
        if key.code == KeyCode::Esc
            || (self.tab == ActiveTab::Finder
                && self
                    .keybinds
                    .finder
                    .dismiss_hover
                    .contains(key))
        {
            self.dismiss_hint_for_session();
            self.dismiss_finder_hover();
            return Some(AppAction::None);
        }
        if self
            .keybinds
            .global
            .dismiss_hint_forever
            .contains(key)
        {
            self.dismiss_hint_forever();
            self.dismiss_finder_hover();
            return Some(AppAction::SaveHintsPrefs);
        }
        if self
            .keybinds
            .global
            .toggle_hint
            .contains(key)
        {
            self.toggle_hint();
            return Some(AppAction::None);
        }
        None
    }
}
