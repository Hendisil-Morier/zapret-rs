//! Tab 7 (`Settings`) interactive `config.toml`, theme preset, and live keybinding manager.

/// Keyboard events, codes, and modifiers captured during live keybind remapping.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Complete remappable keybinding table updated live from Tab 7.
use crate::tui::keybinds::schema::Keybinds;
/// Single key binding chord constructed from live terminal [`KeyEvent`] capture.
use crate::tui::keybinds::spec::{KeyBind, KeyList};
/// Declarative Tab 7 option descriptors shared with renderer, clipboard, and reset actions.
use crate::tui::settings::specs::{SETTING_SPECS, SettingKind};
/// Top-level mutable TUI state updated by Tab 7 interactions.
use crate::tui::state::AppState;
/// Side-effect actions, inline text editing, and clamped cursor-stepping helpers for Tab 7.
use crate::tui::types::{AppAction, TextInputOutcome, handle_inline_text_key_with_cursor, step_selection};

/// Focused column on Tab 7 (`Settings`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsFocus
{
    /// Left column listing `config.toml` scalar options and Theme preset.
    #[default]
    Options,
    /// Right scrollable keybindings table (`Scope.Action` -> `Keys`).
    Keybinds,
}

/// Option row selectable inside Tab 7's left `Options` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingRow
{
    /// Built-in color palette preset (`neon`, `tokyo`, `dracula`, `gruvbox`, `ansi`).
    ThemePreset,
    /// Path to managed `nfqws2.toml` loaded into Finder/Config/Run tabs.
    Nfqws2Config,
    /// Optional explicit directory containing `zapret-lib.lua` and `zapret-antidpi.lua`.
    LuaDir,
    /// Manual `nftables` / firewall management flag (`--no-nft`).
    NoNft,
    /// Optional Unix control socket override for daemon attach mode.
    ControlSocket,
    /// Contextual hint popup display mode (`Auto (1s dwell)`, `Manual (keybind)`, `Off`).
    HintsMode,
    /// Action row clearing permanently dismissed field hints and restoring session hints.
    ResetHints,
    /// Optional persistent autohostlist debug log path stored in `config.toml`.
    AutohostlistDebug,
}

impl SettingRow
{
    /// Ordered option rows rendered in Tab 7's left pane.
    pub const ALL: [Self; 8] = [
        Self::ThemePreset,
        Self::Nfqws2Config,
        Self::LuaDir,
        Self::NoNft,
        Self::ControlSocket,
        Self::HintsMode,
        Self::ResetHints,
        Self::AutohostlistDebug,
    ];
}

/// Interactive state for Tab 7 (`Settings`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsTabState
{
    /// Currently focused column (`Options` or `Keybinds`).
    pub focus: SettingsFocus,
    /// Selected row inside `SettingRow::ALL`.
    pub option_sel: usize,
    /// Selected row inside [`Keybinds::entry_ids`].
    pub keybind_sel: usize,
    /// Inline text editing active for a path row in `Options`.
    pub editing_option: bool,
    /// Draft buffer edited while `editing_option` is `true`.
    pub edit_buf: String,
    /// Byte cursor inside `edit_buf` while `editing_option` is `true`.
    pub edit_cursor: usize,
    /// Waiting for the next raw [`KeyEvent`] to bind to `Keybinds::entry_ids()[keybind_sel]`.
    pub capturing_rebind: bool,
    /// `true` when memory holds unsaved changes compared to `config.toml` on disk.
    pub dirty: bool,
}

impl SettingsTabState
{
    /// Alternates focus between `Options` and `Keybinds` columns.
    pub fn toggle_focus(&mut self)
    {
        self.focus = match self.focus
        {
            SettingsFocus::Options => SettingsFocus::Keybinds,
            SettingsFocus::Keybinds => SettingsFocus::Options,
        };
    }

    /// Moves row cursor inside the focused Tab 7 column cleanly within bounds.
    pub fn move_selection(&mut self, delta: isize)
    {
        let (len, target) = match self.focus
        {
            SettingsFocus::Options => (SettingRow::ALL.len(), &mut self.option_sel),
            SettingsFocus::Keybinds => (Keybinds::entry_ids().len(), &mut self.keybind_sel),
        };
        *target = step_selection(*target, len, delta);
    }
    /// Enters inline option path editing initialized to `value` with cursor at the end.
    pub(crate) fn begin_option_edit(&mut self, value: String)
    {
        self.edit_cursor = value.len();
        self.edit_buf = value;
        self.editing_option = true;
    }
}

/// Converts a captured terminal [`KeyEvent`] into a canonical [`KeyBind`].
fn normalize_captured_key(event: KeyEvent) -> KeyBind
{
    if event.code == KeyCode::BackTab
        || (event.code == KeyCode::Tab
            && event
                .modifiers
                .contains(KeyModifiers::SHIFT))
    {
        return KeyBind { code: KeyCode::BackTab, modifiers: KeyModifiers::NONE };
    }
    let modifiers = match event.code
    {
        KeyCode::Char(_) => event.modifiers & (KeyModifiers::CONTROL | KeyModifiers::ALT),
        _ => event.modifiers & (KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SHIFT),
    };
    KeyBind { code: event.code, modifiers }
}

impl AppState
{
    /// Handles Tab 7 (`Settings`) navigation, live rebinding, path edits, save, reload, and `$EDITOR`.
    pub(crate) fn handle_settings_key(&mut self, key: KeyEvent) -> AppAction
    {
        if self
            .settings
            .capturing_rebind
        {
            let cancel_esc = key.code == KeyCode::Esc
                && !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
            let cancel_ctrl_c = matches!(key.code, KeyCode::Char('c' | 'C'))
                && key
                    .modifiers
                    .contains(KeyModifiers::CONTROL);
            if cancel_esc || cancel_ctrl_c
            {
                self.settings
                    .capturing_rebind = false;
                self.status_banner = "Cancelled keybind capture.".to_owned();
                return AppAction::None;
            }
            if let Some(id) = Keybinds::entry_ids().get(
                self.settings
                    .keybind_sel,
            )
            {
                let bound = normalize_captured_key(key);
                let label = bound.format_label();
                if let Some(slot) = self
                    .keybinds
                    .lookup_mut(id)
                {
                    *slot = KeyList(vec![bound]);
                }
                self.settings
                    .capturing_rebind = false;
                self.settings
                    .dirty = true;
                let save_key = self
                    .keybinds
                    .settings
                    .save
                    .primary_label();
                self.status_banner = format!("Bound '{id}' to [{label}] (press '{save_key}' to save).");
            }
            return AppAction::None;
        }

        if self
            .settings
            .editing_option
        {
            match handle_inline_text_key_with_cursor(
                &mut self
                    .settings
                    .edit_buf,
                &mut self
                    .settings
                    .edit_cursor,
                key,
            )
            {
                TextInputOutcome::Cancelled =>
                {
                    self.settings
                        .editing_option = false;
                    self.status_banner = "Cancelled option edit.".to_owned();
                }
                TextInputOutcome::Submitted => self.apply_edited_setting_row(),
                TextInputOutcome::Edited | TextInputOutcome::Ignored =>
                {}
            }
            return AppAction::None;
        }

        let nav = &self
            .keybinds
            .nav;
        let sk = &self
            .keybinds
            .settings;
        if nav
            .left
            .contains(key)
            || nav
                .right
                .contains(key)
        {
            self.settings
                .toggle_focus();
        }
        else if let Some(delta) = nav.vertical_delta(key, 10)
        {
            self.settings
                .move_selection(delta);
        }
        else if sk
            .save
            .contains(key)
        {
            return AppAction::SaveAppConfig;
        }
        else if sk
            .reload
            .contains(key)
        {
            return AppAction::ReloadAppConfig;
        }
        else if sk
            .edit
            .contains(key)
        {
            return AppAction::EditAppConfig;
        }
        else if sk
            .rebind
            .contains(key)
        {
            self.activate_selected_setting_or_keybind();
        }
        else if sk
            .reset
            .contains(key)
        {
            self.reset_selected_setting_or_keybind();
        }
        AppAction::None
    }

    /// Activates the focused setting row (`Options`) or enters capture mode (`Keybinds`).
    pub(crate) fn activate_selected_setting_or_keybind(&mut self)
    {
        if self
            .settings
            .focus
            == SettingsFocus::Keybinds
        {
            if let Some(id) = Keybinds::entry_ids().get(
                self.settings
                    .keybind_sel,
            )
            {
                self.settings
                    .capturing_rebind = true;
                self.status_banner = format!("Press new key for '{id}' (Esc cancel)...");
            }
            return;
        }
        let Some(spec) = SETTING_SPECS.get(
            self.settings
                .option_sel,
        )
        else
        {
            return;
        };
        if spec.kind == SettingKind::Path
        {
            let seed = (spec.edit_seed)(self);
            self.settings
                .begin_option_edit(seed);
        }
        else
        {
            (spec.apply)(self, String::new());
        }
    }

    /// Commits `self.settings.edit_buf` into the currently selected `Options` path field.
    fn apply_edited_setting_row(&mut self)
    {
        let val = self
            .settings
            .edit_buf
            .trim()
            .to_owned();
        self.settings
            .editing_option = false;
        self.settings
            .edit_buf
            .clear();
        if let Some(spec) = SETTING_SPECS.get(
            self.settings
                .option_sel,
        )
        {
            (spec.apply)(self, val);
        }
    }
}
