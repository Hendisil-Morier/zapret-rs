//! Active focus-to-[`HintId`] resolution, anchor geometry, and [`AppState`] hint lifecycle.

/// Monotonic dwell-timer timestamp passed to [`crate::tui::HintState::poll`].
use std::time::Instant;

/// Keyboard event and `Esc` matching for active contextual hint popups.
use crossterm::event::{KeyCode, KeyEvent};
/// Bounding layout rectangles aligned with tab panel renderers.
use ratatui::layout::{Constraint, Direction, Layout, Rect};

/// Domain manager mode selector determining whether Tab 6 hints show the onboarding panel.
use crate::tools::DomainManagerMode;
/// Contextual hint catalog identifier enum and ordered variant slice.
use crate::tui::hints::HintId;
/// Tab 6 Auto Hostlist versus Blacklist focus selector.
use crate::tui::hostlist_tab::HostlistFocus;
/// Shared Tab 2 vertical pane splitter aligned with `draw_run_tab`.
use crate::tui::render_run::split_run_tab_rows;
/// Declarative Tab 7 option descriptors providing per-row contextual [`HintId`] bindings.
use crate::tui::setting_specs::SETTING_SPECS;
/// Tab 7 Settings option row/panel focus selector.
use crate::tui::settings_tab::SettingsFocus;
/// Application state queried for active tab, panel focus, modals, and text editors.
use crate::tui::state::AppState;
/// Two-column banner layout splitter aligned with Tab 6 and Tab 7 renderers.
use crate::tui::theme::split_banner_and_two_columns;
/// Navigation, action, tab-focus, and Tab 1 panel/status enums.
use crate::tui::types::{ActiveTab, AppAction, ConfigFocus, FinderFocus, FinderStatus, RunFocus};

/// Ordered Tab 1 Finder field identifiers matching `FinderField::ALL`.
pub const FINDER_FIELD_HINTS: &[HintId] = {
    /// Unqualified Tab 1 hint variants aligned 1:1 with `FinderField::ALL`.
    use HintId::*;
    &[
        FinderDomains,
        FinderProtoHttp,
        FinderProtoTls12,
        FinderProtoTls13,
        FinderProtoHttp3,
        FinderIpMode,
        FinderLevel,
        FinderStopOnFirst,
        FinderNoNft,
        FinderLuaDir,
        FinderOutputPath,
        FinderDomainScope,
        FinderCircular,
        FinderNetworkScope,
    ]
};

/// Ordered Tab 5 check labels paired explicitly with their [`HintId`] targets.
pub const STATUS_CHECK_HINTS: &[(&str, HintId)] = &[
    ("Privileges", HintId::StatusPrivileges),
    ("Packet Driver", HintId::StatusDriver),
    ("Lua Scripts", HintId::StatusLua),
    ("Probe (curl)", HintId::StatusProbe),
    ("DNS Resolver", HintId::StatusDns),
    ("Config", HintId::StatusConfig),
    ("Daemon & IPC", HintId::StatusDaemonIpc),
    ("Web UI", HintId::StatusWebUi),
    ("Strategy Scan", HintId::StatusStrategyScan),
    ("Speed Test", HintId::StatusSpeedTest),
    ("Active Network", HintId::StatusNetwork),
];

/// Ordered Tab 7 option row [`HintId`] targets matching `SettingRow::ALL`.
pub const SETTING_ROW_HINTS: &[HintId] = &[
    HintId::SettingsTheme,
    HintId::SettingsNfqws2Config,
    HintId::SettingsLuaDir,
    HintId::SettingsNoNft,
    HintId::SettingsControlSocket,
    HintId::SettingsHintsMode,
    HintId::SettingsResetHints,
    HintId::SettingsAutohostlistDebug,
];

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

/// Splits `area` into two panes along `dir`, returning `[first, second]`.
fn split2(area: Rect, dir: Direction, c0: Constraint, c1: Constraint) -> [Rect; 2]
{
    let parts = Layout::default()
        .direction(dir)
        .constraints([c0, c1])
        .split(area);
    [parts[0], parts[1]]
}

/// Computes a clamped row index and 1-row screen anchor inside `list_area`.
fn row_anchor(row_count: usize, row_idx: usize, list_area: Rect, header_rows: u16) -> (usize, Rect)
{
    let idx = row_idx.min(row_count.saturating_sub(1));
    let row_y = (list_area.y + header_rows + idx as u16).min(
        list_area
            .bottom()
            .saturating_sub(1),
    );
    (idx, Rect { x: list_area.x, y: row_y, width: list_area.width, height: 1 })
}

/// Computes a 1-row anchor and selects the clamped hint ID from `hints` at `row_idx`.
fn row_hint(hints: &[HintId], row_idx: usize, list_area: Rect, header_rows: u16) -> (HintId, Rect)
{
    let (idx, anchor) = row_anchor(hints.len(), row_idx, list_area, header_rows);
    (hints[idx], anchor)
}

/// Resolves both the active contextual [`HintId`] and its screen anchor rectangle inside `body`.
pub(crate) fn resolve_hint_context(state: &AppState, body: Rect) -> Option<(HintId, Rect)>
{
    match state.tab
    {
        ActiveTab::Finder => resolve_finder_hint_context(state, body),
        ActiveTab::Run =>
        {
            let rows = split_run_tab_rows(state, body);
            Some(match state.focus.run
            {
                RunFocus::Inspector => (HintId::RunInspector, rows[2]),
                RunFocus::Log => (HintId::RunLog, rows[3]),
            })
        }
        ActiveTab::Config =>
        {
            let cols =
                split2(body, Direction::Horizontal, Constraint::Percentage(58), Constraint::Percentage(42));
            Some(
                match state
                    .focus
                    .config
                {
                    ConfigFocus::Toml => (HintId::ConfigToml, cols[0]),
                    ConfigFocus::Nft => (HintId::ConfigNft, cols[1]),
                },
            )
        }
        ActiveTab::Speed =>
        {
            let rows = split2(body, Direction::Vertical, Constraint::Length(4), Constraint::Min(6));
            Some((HintId::SpeedSummary, rows[0]))
        }
        ActiveTab::Status =>
        {
            let rows = split2(body, Direction::Vertical, Constraint::Min(8), Constraint::Length(5));
            let sel = state
                .status
                .selected;
            let name = state
                .status
                .checks
                .get(sel)?
                .name;
            let (_, hint_id) = STATUS_CHECK_HINTS
                .iter()
                .find(|&&(candidate, _)| candidate == name)?;
            Some((*hint_id, row_anchor(STATUS_CHECK_HINTS.len(), sel, rows[0], 2).1))
        }
        ActiveTab::Hostlist =>
        {
            let (_, cols) = split_banner_and_two_columns(body, 56, 44);
            Some(
                match state
                    .config
                    .domain_manager_mode
                {
                    DomainManagerMode::Unconfigured => (HintId::HostlistUnconfigured, cols[0].union(cols[1])),
                    _ => match state
                        .hostlist
                        .focus
                    {
                        HostlistFocus::AutoHostlist => (HintId::HostlistAuto, cols[0]),
                        HostlistFocus::Blacklist => (HintId::HostlistBlacklist, cols[1]),
                    },
                },
            )
        }
        ActiveTab::Settings =>
        {
            let (_, cols) = split_banner_and_two_columns(body, 40, 60);
            Some(
                match state
                    .settings
                    .focus
                {
                    SettingsFocus::Options =>
                    {
                        let (idx, anchor) = row_anchor(
                            SETTING_SPECS.len(),
                            state
                                .settings
                                .option_sel,
                            cols[0],
                            1,
                        );
                        (SETTING_SPECS[idx].hint, anchor)
                    }
                    SettingsFocus::Keybinds => (HintId::SettingsKeybinds, cols[1]),
                },
            )
        }
    }
}

/// Resolves Tab 1 [`HintId`] and bounding anchor geometry inside `body`.
fn resolve_finder_hint_context(state: &AppState, body: Rect) -> Option<(HintId, Rect)>
{
    let cols = split2(body, Direction::Horizontal, Constraint::Percentage(42), Constraint::Percentage(58));
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Percentage(52), Constraint::Min(5)])
        .split(cols[1]);
    Some(
        match state
            .focus
            .finder
        {
            FinderFocus::Setup => row_hint(
                FINDER_FIELD_HINTS,
                state
                    .finder
                    .focus_idx,
                cols[0],
                1,
            ),
            FinderFocus::Results => (HintId::FinderResults, right[1]),
            FinderFocus::Log => (HintId::FinderLog, right[2]),
        },
    )
}

/// Resolves the contextual [`HintId`] matching whatever field or panel currently has focus in `state`.
pub fn active_hint_id(state: &AppState) -> Option<HintId>
{
    resolve_hint_context(state, Rect::default()).map(|(id, _)| id)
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
            else if crate::tools::expand_tilde(path).is_dir()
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
        self.hints
            .toggle(target, Instant::now())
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
        {
            self.dismiss_hint_for_session();
            return Some(AppAction::None);
        }
        if self
            .keybinds
            .global
            .dismiss_hint_forever
            .contains(key)
        {
            self.dismiss_hint_forever();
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
