//! Tab 6 (`Hostlist`) mode-aware Domain Manager state, keyboard/mouse navigation, and action dispatch.

/// Key events handled on Tab 6 for list selection, filtering, deletion, and moves.
use crossterm::event::KeyEvent;
/// Layout position and bounding rectangle types aligned with `draw_hostlist_tab`.
use ratatui::layout::{Position, Rect};

/// Mode enum and targeted `hostlist_domains` entry descriptors rendered in Tab 6.
use crate::tools::{DomainManagerMode, TargetedDomainEntry};
/// Offline test wrappers delegating to `hostlist_ops` and shared unconfigured status copy.
use crate::tui::hostlist::ops::{
    UNCONFIGURED_DOMAINS_MSG, delete_selected_hostlist_domain, move_selected_hostlist_entry,
    toggle_autohostlist_debug,
};
/// Centered prompt modals used when adding targeted, autohostlist, or blacklist domains.
use crate::tui::modals::prompt::{PromptKind, PromptModal};
/// Shared mouse two-column splitter and windowed row click mapper.
use crate::tui::mouse::core::{click_windowed_row, split_header_and_columns};
/// Mutable top-level TUI state updated by Tab 6 interactions.
use crate::tui::state::AppState;
/// Shared Tab 3 TOML/domain state inspected across Tab 6 modes.
use crate::tui::tab_states::ConfigTabState;
/// Shared side-effect action, inline text editing, and cursor stepping helpers.
use crate::tui::types::{AppAction, TextInputOutcome, handle_inline_text_key_with_cursor, step_selection};

/// Focused list column on Tab 6 (target domain column on the left vs `Blacklist` on the right).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostlistFocus
{
    /// Left column listing active target domains (`Auto Hostlist` or `Scanned Only` `hostlist_domains`).
    #[default]
    AutoHostlist,
    /// Right column (or full view in `Catch-All`) listing permanently excluded domains (`hostlist_exclude`).
    Blacklist,
}

/// Interactive state for Tab 6 (`Domain Manager`): focused column, cursors, and live `/` filter.
#[derive(Debug, Clone, Default)]
pub struct HostlistTabState
{
    /// Currently focused column receiving cursor/delete keys (`Tab` / `Left` / `Right`).
    pub focus: HostlistFocus,
    /// Selected row index inside the filtered left-column target list (`Auto Hostlist` or `Targeted`).
    pub auto_sel: usize,
    /// Selected row index inside the filtered `Blacklist` list.
    pub blacklist_sel: usize,
    /// Case-insensitive substring filter applied across visible lists (`/`).
    pub filter: String,
    /// Byte cursor inside [`Self::filter`] while editing.
    pub filter_cursor: usize,
    /// `true` while typing into the `/` filter box.
    pub filter_editing: bool,
}

impl HostlistTabState
{
    /// Toggles focus between the left target column and `Blacklist` when both columns are active.
    pub fn toggle_focus(&mut self)
    {
        self.focus = match self.focus
        {
            HostlistFocus::AutoHostlist => HostlistFocus::Blacklist,
            HostlistFocus::Blacklist => HostlistFocus::AutoHostlist,
        };
    }

    /// Returns filtered Auto Hostlist domain slices matching `self.filter`.
    pub fn filtered_auto<'a>(&self, config: &'a ConfigTabState) -> Vec<&'a str>
    {
        filter_domain_slice(&config.autohostlist_entries, &self.filter)
    }

    /// Returns filtered `(domain, optional_section)` Auto Hostlist rows preserving per-network sections.
    pub fn filtered_auto_rows<'a>(&self, config: &'a ConfigTabState) -> Vec<(&'a str, Option<&'a str>)>
    {
        if config
            .autohostlist_sectioned
            .is_empty()
        {
            return self
                .filtered_auto(config)
                .into_iter()
                .map(|d| (d, None))
                .collect();
        }
        let needle = self
            .filter
            .trim()
            .to_ascii_lowercase();
        config
            .autohostlist_sectioned
            .iter()
            .filter(|e| {
                matches_filter_needle(&e.domain, &needle)
                    || e.section
                        .as_deref()
                        .is_some_and(|s| matches_filter_needle(s, &needle))
            })
            .map(|e| {
                (
                    e.domain
                        .as_str(),
                    e.section
                        .as_deref(),
                )
            })
            .collect()
    }

    /// Returns the highlighted `(domain, section)` pair in the Auto Hostlist column when backed by disk sections.
    pub fn selected_auto_section(&self, config: &ConfigTabState) -> Option<Option<String>>
    {
        if config
            .autohostlist_sectioned
            .is_empty()
        {
            return None;
        }
        self.filtered_auto_rows(config)
            .get(self.auto_sel)
            .map(|(_, sec)| sec.map(str::to_owned))
    }

    /// Returns filtered `Scanned Only` targeted entries matching `self.filter`.
    pub fn filtered_targeted<'a>(&self, config: &'a ConfigTabState) -> Vec<&'a TargetedDomainEntry>
    {
        let needle = self
            .filter
            .trim()
            .to_ascii_lowercase();
        config
            .targeted_entries
            .iter()
            .filter(|entry| matches_filter_needle(&entry.domain, &needle))
            .collect()
    }

    /// Returns filtered Blacklist domain slices matching `self.filter`.
    pub fn filtered_blacklist<'a>(&self, config: &'a ConfigTabState) -> Vec<&'a str>
    {
        filter_domain_slice(&config.exclude_entries, &self.filter)
    }

    /// Returns visible left-column row count for the active `DomainManagerMode`.
    fn left_len(&self, config: &ConfigTabState) -> usize
    {
        match config.domain_manager_mode
        {
            DomainManagerMode::AutoHostlist => self
                .filtered_auto_rows(config)
                .len(),
            DomainManagerMode::ScannedOnly => self
                .filtered_targeted(config)
                .len(),
            DomainManagerMode::CatchAll | DomainManagerMode::Unconfigured => 0,
        }
    }

    /// Returns the currently highlighted domain in the focused column, if any.
    pub fn selected_domain(&self, config: &ConfigTabState) -> Option<String>
    {
        if config.domain_manager_mode == DomainManagerMode::Unconfigured
        {
            return None;
        }
        match self.focus
        {
            HostlistFocus::AutoHostlist => match config.domain_manager_mode
            {
                DomainManagerMode::AutoHostlist => self
                    .filtered_auto_rows(config)
                    .get(self.auto_sel)
                    .map(|(d, _)| (*d).to_owned()),
                DomainManagerMode::ScannedOnly => self
                    .filtered_targeted(config)
                    .get(self.auto_sel)
                    .map(|entry| {
                        entry
                            .domain
                            .clone()
                    }),
                DomainManagerMode::CatchAll | DomainManagerMode::Unconfigured => None,
            },
            HostlistFocus::Blacklist => self
                .filtered_blacklist(config)
                .get(self.blacklist_sel)
                .map(|s| (*s).to_owned()),
        }
    }

    /// Clamps both cursors cleanly within the current filtered list lengths.
    pub fn clamp_selection(&mut self, config: &ConfigTabState)
    {
        self.auto_sel = step_selection(self.auto_sel, self.left_len(config), 0);
        self.blacklist_sel = step_selection(
            self.blacklist_sel,
            self.filtered_blacklist(config)
                .len(),
            0,
        );
    }

    /// Moves the active column's cursor by signed `delta`, clamped at list bounds.
    pub fn move_selection(&mut self, config: &ConfigTabState, delta: isize)
    {
        match self.focus
        {
            HostlistFocus::AutoHostlist =>
            {
                self.auto_sel = step_selection(self.auto_sel, self.left_len(config), delta);
            }
            HostlistFocus::Blacklist =>
            {
                let len = self
                    .filtered_blacklist(config)
                    .len();
                self.blacklist_sel = step_selection(self.blacklist_sel, len, delta);
            }
        }
    }
}

/// Checks whether `item` matches a lowercased, trimmed filter needle cleanly.
fn matches_filter_needle(item: &str, needle: &str) -> bool
{
    needle.is_empty()
        || item
            .to_ascii_lowercase()
            .contains(needle)
}

/// Filters `entries` case-insensitively when `query` is non-empty.
fn filter_domain_slice<'a>(entries: &'a [String], query: &str) -> Vec<&'a str>
{
    let needle = query
        .trim()
        .to_ascii_lowercase();
    entries
        .iter()
        .filter(|item| matches_filter_needle(item, &needle))
        .map(String::as_str)
        .collect()
}

impl AppState
{
    /// Applies key presses while the incremental `/` search input is focused on Tab 6.
    fn handle_hostlist_filter_key(&mut self, key: KeyEvent)
    {
        match handle_inline_text_key_with_cursor(
            &mut self
                .hostlist
                .filter,
            &mut self
                .hostlist
                .filter_cursor,
            key,
        )
        {
            TextInputOutcome::Cancelled =>
            {
                self.hostlist
                    .filter_editing = false;
                self.hostlist
                    .clamp_selection(&self.config);
            }
            TextInputOutcome::Submitted =>
            {
                self.hostlist
                    .filter_editing = false
            }
            TextInputOutcome::Edited => self
                .hostlist
                .clamp_selection(&self.config),
            TextInputOutcome::Ignored =>
            {}
        }
    }

    /// Handles `[a]` Add Domain according to active `DomainManagerMode`.
    fn trigger_add_domain_prompt(&mut self)
    {
        match self
            .config
            .domain_manager_mode
        {
            DomainManagerMode::AutoHostlist =>
            {
                self.prompt_modal = Some(PromptModal::open(PromptKind::AddAutoHostlist));
            }
            DomainManagerMode::ScannedOnly =>
            {
                if self
                    .config
                    .profile_targets
                    .is_empty()
                {
                    self.status_banner =
                        "No [[profiles]] in nfqws2.toml yet; scan or load a config first.".to_owned();
                }
                else
                {
                    self.prompt_modal = Some(PromptModal::open_targeted(
                        &self
                            .config
                            .profile_targets,
                        None,
                        false,
                    ));
                }
            }
            DomainManagerMode::CatchAll =>
            {
                self.status_banner =
                    "Catch-all applies to all non-blacklisted domains; press 'b' to blacklist.".to_owned();
            }
            DomainManagerMode::Unconfigured =>
            {
                self.status_banner = UNCONFIGURED_DOMAINS_MSG.to_owned();
            }
        }
    }

    /// Handles `[m]` / `[x]` entry transfers according to active `DomainManagerMode` and column focus.
    fn trigger_move_entry_action(&mut self) -> AppAction
    {
        if self
            .config
            .domain_manager_mode
            == DomainManagerMode::Unconfigured
        {
            self.status_banner = UNCONFIGURED_DOMAINS_MSG.to_owned();
            return AppAction::None;
        }
        let Some(domain) = self
            .hostlist
            .selected_domain(&self.config)
        else
        {
            self.status_banner = "No domain selected to move.".to_owned();
            return AppAction::None;
        };
        if self
            .hostlist
            .focus
            == HostlistFocus::Blacklist
        {
            match self
                .config
                .domain_manager_mode
            {
                DomainManagerMode::AutoHostlist => return AppAction::MoveHostlistEntry,
                DomainManagerMode::ScannedOnly =>
                {
                    self.prompt_modal = Some(PromptModal::open_targeted(
                        &self
                            .config
                            .profile_targets,
                        Some(&domain),
                        true,
                    ));
                    return AppAction::None;
                }
                DomainManagerMode::CatchAll =>
                {
                    self.status_banner =
                        "Catch-all handles all non-blacklisted domains; press 'd' to remove from Blacklist."
                            .to_owned();
                    return AppAction::None;
                }
                DomainManagerMode::Unconfigured =>
                {
                    self.status_banner = UNCONFIGURED_DOMAINS_MSG.to_owned();
                    return AppAction::None;
                }
            }
        }
        AppAction::MoveHostlistEntry
    }

    /// Dispatches domain addition, removal, move, and reload shortcuts on Tab 6.
    fn handle_hostlist_action_key(&mut self, key: KeyEvent) -> AppAction
    {
        let hl = &self
            .keybinds
            .hostlist;
        if hl
            .filter
            .contains(key)
        {
            self.hostlist
                .filter_editing = true;
            self.hostlist
                .filter_cursor = self
                .hostlist
                .filter
                .len();
        }
        else if !self
            .hostlist
            .filter
            .is_empty()
            && hl
                .clear_filter
                .contains(key)
        {
            self.hostlist
                .filter
                .clear();
            self.hostlist
                .filter_cursor = 0;
            self.hostlist
                .clamp_selection(&self.config);
        }
        else if hl
            .add_auto
            .contains(key)
        {
            self.trigger_add_domain_prompt();
        }
        else if hl
            .add_blacklist
            .contains(key)
        {
            if self
                .config
                .domain_manager_mode
                == DomainManagerMode::Unconfigured
            {
                self.status_banner = UNCONFIGURED_DOMAINS_MSG.to_owned();
            }
            else
            {
                self.prompt_modal = Some(PromptModal::open(PromptKind::BlacklistDomain));
            }
        }
        else if hl
            .delete
            .contains(key)
        {
            if self
                .config
                .domain_manager_mode
                == DomainManagerMode::Unconfigured
            {
                self.status_banner = UNCONFIGURED_DOMAINS_MSG.to_owned();
            }
            else if self
                .hostlist
                .selected_domain(&self.config)
                .is_some()
            {
                return AppAction::DeleteSelectedDomain;
            }
            else
            {
                self.status_banner = "No domain selected to remove.".to_owned();
            }
        }
        else if hl
            .move_entry
            .contains(key)
        {
            return self.trigger_move_entry_action();
        }
        else if hl
            .reload
            .contains(key)
        {
            return AppAction::ReloadLists;
        }
        else if hl
            .toggle_debug
            .contains(key)
        {
            return AppAction::ToggleAutohostlistDebug;
        }
        AppAction::None
    }

    /// Handles `/` search input, cursor navigation, add prompts, direct delete, and exclude transfers on Tab 6.
    pub(crate) fn handle_hostlist_key(&mut self, key: KeyEvent) -> AppAction
    {
        if self
            .hostlist
            .filter_editing
        {
            self.handle_hostlist_filter_key(key);
            return AppAction::None;
        }

        let nav = &self
            .keybinds
            .nav;
        if nav
            .left
            .contains(key)
            || nav
                .right
                .contains(key)
        {
            if self
                .config
                .domain_manager_mode
                .is_two_column()
            {
                self.hostlist
                    .toggle_focus();
            }
        }
        else if let Some(delta) = nav.vertical_delta(key, 10)
        {
            self.hostlist
                .move_selection(&self.config, delta);
        }
        else
        {
            return self.handle_hostlist_action_key(key);
        }
        AppAction::None
    }
}

/// Offline wrapper deleting the highlighted domain in Tab 6 without a daemon session (used by tests).
pub fn delete_selected_hostlist_offline(state: &mut AppState)
{
    let _ = delete_selected_hostlist_domain(state);
}

/// Offline wrapper moving the highlighted Tab 6 entry between lists without a daemon session.
pub fn move_selected_hostlist_offline(state: &mut AppState)
{
    let _ = move_selected_hostlist_entry(state);
}

/// Offline wrapper toggling `autohostlist_debug` in `state` and `state.app_config_path` (used by tests).
pub fn toggle_autohostlist_debug_offline(state: &mut AppState)
{
    toggle_autohostlist_debug(state);
}

/// Updates selection or focus inside one Tab 6 column (`cols[0]` or `cols[1]`) on click/scroll.
fn apply_hostlist_col_mouse(
    state: &mut AppState,
    pos: Position,
    rect: Rect,
    focus: HostlistFocus,
    is_left: bool,
    scroll_dir: Option<isize>,
)
{
    state
        .hostlist
        .focus = focus;
    if let Some(dir) = scroll_dir
    {
        state
            .hostlist
            .move_selection(&state.config, dir);
    }
    else if is_left
    {
        let len = if focus == HostlistFocus::AutoHostlist
        {
            state
                .hostlist
                .left_len(&state.config)
        }
        else
        {
            state
                .hostlist
                .filtered_blacklist(&state.config)
                .len()
        };
        let sel = if focus == HostlistFocus::AutoHostlist
        {
            &mut state
                .hostlist
                .auto_sel
        }
        else
        {
            &mut state
                .hostlist
                .blacklist_sel
        };
        click_windowed_row(pos.y, rect, 1, len, sel);
    }
}

/// Handles Tab 6 clicks (switching focused list and selecting rows) and mouse-wheel cursor scrolling.
pub(crate) fn handle_hostlist_mouse(
    state: &mut AppState,
    pos: Position,
    is_left: bool,
    scroll_dir: Option<isize>,
    body: Rect,
)
{
    let cols = split_header_and_columns(body, 56, 44);
    if state
        .config
        .domain_manager_mode
        == DomainManagerMode::Unconfigured
    {
        return;
    }
    if state
        .config
        .domain_manager_mode
        == DomainManagerMode::CatchAll
    {
        let full_cols = cols[0].union(cols[1]);
        if full_cols.contains(pos)
        {
            apply_hostlist_col_mouse(state, pos, full_cols, HostlistFocus::Blacklist, is_left, scroll_dir);
        }
        return;
    }
    if cols[0].contains(pos)
    {
        apply_hostlist_col_mouse(state, pos, cols[0], HostlistFocus::AutoHostlist, is_left, scroll_dir);
    }
    else if cols[1].contains(pos)
    {
        apply_hostlist_col_mouse(state, pos, cols[1], HostlistFocus::Blacklist, is_left, scroll_dir);
    }
}
