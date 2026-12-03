//! Tab 7 side-effectful `config.toml` save/reload/$EDITOR and mouse interaction helpers.

/// Layout position and bounding rectangle types aligned with `draw_settings_tab`.
use ratatui::layout::{Position, Rect};

/// Expansion of `~/` paths, default config path, and auto-detected Lua directory helpers.
use crate::tools::{default_output_config_path, detect_lua_dir, expand_tilde};
/// Centralized `config.toml` parser, default generator, and surgical saver.
use crate::tui::app_config::{ResolvedAppConfig, parse_app_config_str};
use crate::tui::app_config_save::ensure_default_app_config_file;
/// Unprivileged `$VISUAL` / `$EDITOR` launcher reused for editing `config.toml`.
use crate::tui::editor::{resolve_editor_command, spawn_unprivileged_editor};
/// Complete remappable keymap baseline used when resetting modified bindings.
use crate::tui::keybind_schema::Keybinds;
/// Shared mouse two-column splitter and windowed row click mapper.
use crate::tui::mouse::{click_windowed_row, split_header_and_columns};
/// Terminal alternate-screen session wrapper suspended cleanly while `$EDITOR` runs.
use crate::tui::session::TerminalSession;
/// Tab 7 table metrics and selectable option/keybind descriptors.
use crate::tui::settings_tab::{KEYBIND_ENTRIES, SettingRow, SettingsFocus};
/// Mutable top-level TUI state updated by Tab 7 actions.
use crate::tui::state::AppState;

/// Saves active Tab 7 settings, `[finder]` / `[hints]` prefs, theme, and customized keybinds cleanly.
pub(crate) fn save_app_config_from_settings(state: &mut AppState)
{
    let finder = state.finder_prefs();
    match crate::tui::app_config_save::save_settings_surgically_with_prefs(
        &state.app_config_path,
        &state
            .finder
            .output_path,
        &state
            .finder
            .lua_dir_input,
        state
            .finder
            .no_nft,
        state
            .run
            .control_socket_override
            .as_deref(),
        crate::tui::app_config_save::PersistentPrefs {
            finder: Some(&finder),
            hints: Some(
                &state
                    .hints
                    .prefs,
            ),
        },
        state.theme,
        &state.keybinds,
    )
    {
        Ok(msg) =>
        {
            state
                .settings
                .dirty = false;
            state.status_banner = msg;
        }
        Err(err) => state.status_banner = format!("Save config.toml failed: {err}"),
    }
}

/// Reloads `state.app_config_path` from disk and applies theme, keybinds, and path defaults live.
pub(crate) fn reload_app_config_from_disk(state: &mut AppState)
{
    let path = state
        .app_config_path
        .clone();
    let text = match std::fs::read_to_string(&path)
    {
        Ok(t) => t,
        Err(err) =>
        {
            state.status_banner = format!("Reload {} failed: {err}", path.display());
            return;
        }
    };
    match parse_app_config_str(&text, path.clone(), path.parent())
    {
        Ok((resolved, _)) =>
        {
            state.theme = resolved.theme;
            state.keybinds = resolved.keybinds;
            state.apply_finder_prefs(resolved.finder);
            let override_path = resolved
                .hints
                .resolved_override_path(path.parent());
            let (catalog, hints_warn) =
                crate::tui::hints::HintCatalog::load_with_override(Some(&override_path));
            state
                .hints
                .prefs = resolved.hints;
            state
                .hints
                .catalog = catalog;
            state
                .hints
                .reset_dwell(None, std::time::Instant::now());
            if let Some(p) = resolved.nfqws2_config
            {
                state
                    .finder
                    .output_path = p
                    .display()
                    .to_string();
                if let Ok(nfq) = std::fs::read_to_string(&p)
                {
                    state.set_active_toml(nfq);
                }
            }
            if let Some(lua) = resolved.lua_dir
            {
                state
                    .finder
                    .lua_dir_input = lua
                    .display()
                    .to_string();
            }
            state
                .finder
                .no_nft = resolved.no_nft;
            state
                .run
                .control_socket_override = resolved.control_socket;
            state
                .settings
                .dirty = false;
            state.status_banner = hints_warn.unwrap_or_else(|| format!("Reloaded {}", path.display()));
        }
        Err(err) => state.status_banner = format!("Reload failed: {err}"),
    }
}

/// Suspends the TUI to open `state.app_config_path` in `$VISUAL`/`$EDITOR` and reloads on return.
pub(crate) fn edit_app_config_in_editor(state: &mut AppState, session: &mut TerminalSession)
{
    let resolved = ResolvedAppConfig {
        app_config_path: state
            .app_config_path
            .clone(),
        nfqws2_config: Some(expand_tilde(
            &state
                .finder
                .output_path,
        )),
        lua_dir: (!state
            .finder
            .lua_dir_input
            .is_empty())
        .then(|| {
            expand_tilde(
                &state
                    .finder
                    .lua_dir_input,
            )
        }),
        no_nft: state
            .finder
            .no_nft,
        mouse: state.mouse_capture,
        control_socket: state
            .run
            .control_socket_override
            .clone(),
        finder: state.finder_prefs(),
        hints: state
            .hints
            .prefs
            .clone(),
        theme: state.theme,
        keybinds: state
            .keybinds
            .clone(),
    };
    if let Some(err) = ensure_default_app_config_file(
        &resolved,
        &state
            .finder
            .lua_dir_input,
    )
    {
        state.status_banner = err;
        return;
    }
    let path = state
        .app_config_path
        .clone();
    let editor_cmd = resolve_editor_command();
    match session.suspend_for(|| spawn_unprivileged_editor(&editor_cmd, &path))
    {
        Ok(_) => reload_app_config_from_disk(state),
        Err(err) => state.status_banner = err,
    }
}

/// Handles left mouse clicks and scroll wheel events inside Tab 7 (`Settings`).
pub(crate) fn handle_settings_mouse(
    state: &mut AppState,
    pos: Position,
    is_left: bool,
    scroll_dir: Option<isize>,
    body: Rect,
)
{
    let cols = split_header_and_columns(body, 40, 60);
    if cols[0].contains(pos)
    {
        let was_options = state
            .settings
            .focus
            == SettingsFocus::Options;
        state
            .settings
            .focus = SettingsFocus::Options;
        if let Some(dir) = scroll_dir
        {
            if !state
                .settings
                .editing_option
            {
                state
                    .settings
                    .move_selection(if dir < 0 { -1 } else { 1 });
            }
        }
        else if is_left && pos.y > cols[0].y && pos.y + 1 < cols[0].bottom()
        {
            let row = usize::from(pos.y - (cols[0].y + 1));
            if let Some(&setting) = SettingRow::ALL.get(row)
            {
                let already = state
                    .settings
                    .option_sel
                    == row;
                state
                    .settings
                    .option_sel = row;
                state
                    .settings
                    .editing_option = false;
                let is_path = matches!(
                    setting,
                    SettingRow::Nfqws2Config | SettingRow::LuaDir | SettingRow::ControlSocket
                );
                if !is_path || (was_options && already)
                {
                    state.activate_selected_setting_or_keybind();
                }
            }
        }
    }
    else if cols[1].contains(pos)
    {
        let was_kb = state
            .settings
            .focus
            == SettingsFocus::Keybinds;
        state
            .settings
            .focus = SettingsFocus::Keybinds;
        if let Some(dir) = scroll_dir
        {
            if !state
                .settings
                .capturing_rebind
            {
                state
                    .settings
                    .move_selection(if dir < 0 { -1 } else { 1 });
            }
        }
        else if is_left
        {
            let already = click_windowed_row(
                pos.y,
                cols[1],
                2,
                KEYBIND_ENTRIES.len(),
                &mut state
                    .settings
                    .keybind_sel,
            );
            if was_kb && already
            {
                state.activate_selected_setting_or_keybind();
            }
        }
    }
}

impl AppState
{
    /// Cycles `[hints].mode` across `Auto -> Manual -> Off -> Auto`, clearing session mute.
    pub(crate) fn cycle_hints_mode_setting(&mut self)
    {
        self.hints
            .prefs
            .mode = self
            .hints
            .prefs
            .mode
            .next();
        self.hints
            .session_muted = false;
        self.settings
            .dirty = true;
        self.reset_hint();
        let save_key = self
            .keybinds
            .settings
            .save
            .primary_label();
        self.status_banner = format!(
            "Hints mode: {} (press '{save_key}' to save).",
            self.hints
                .prefs
                .mode
                .label()
        );
    }

    /// Clears all permanently dismissed hints and unmutes session hints cleanly.
    pub(crate) fn reset_dismissed_hints_setting(&mut self)
    {
        let cleared = self
            .hints
            .prefs
            .reset_dismissed();
        self.hints
            .session_muted = false;
        self.settings
            .dirty = true;
        self.reset_hint();
        let save_key = self
            .keybinds
            .settings
            .save
            .primary_label();
        self.status_banner = format!("Restored {cleared} hidden hint(s) (press '{save_key}' to save).");
    }

    /// Resets the highlighted `SettingRow` or `KeybindEntrySpec` back to its built-in default.
    pub(crate) fn reset_selected_setting_or_keybind(&mut self)
    {
        if self
            .settings
            .focus
            == SettingsFocus::Keybinds
        {
            if let Some(spec) = KEYBIND_ENTRIES.get(
                self.settings
                    .keybind_sel,
            )
            {
                let defaults = Keybinds::default();
                let def_val = (spec.get)(&defaults).clone();
                let lbl = def_val.joined_label();
                (spec.set)(&mut self.keybinds, def_val);
                self.settings
                    .dirty = true;
                self.status_banner = format!("Reset '{}' to [{lbl}].", spec.id);
            }
            return;
        }
        match SettingRow::ALL
            .get(
                self.settings
                    .option_sel,
            )
            .copied()
        {
            Some(SettingRow::ThemePreset) =>
            {
                self.theme = crate::tui::Theme::neon();
                self.settings
                    .dirty = true;
            }
            Some(SettingRow::Nfqws2Config) =>
            {
                self.finder
                    .output_path = default_output_config_path()
                    .display()
                    .to_string();
                self.settings
                    .dirty = true;
            }
            Some(SettingRow::LuaDir) =>
            {
                self.finder
                    .lua_dir_input = detect_lua_dir(None).map_or_else(String::new, |p| {
                    p.display()
                        .to_string()
                });
                self.settings
                    .dirty = true;
            }
            Some(SettingRow::NoNft) =>
            {
                self.finder
                    .no_nft = false;
                self.settings
                    .dirty = true;
            }
            Some(SettingRow::ControlSocket) =>
            {
                self.run
                    .control_socket_override = None;
                self.settings
                    .dirty = true;
            }
            Some(SettingRow::HintsMode) =>
            {
                self.hints
                    .prefs
                    .mode = crate::tui::hints_state::HintsMode::Auto;
                self.hints
                    .session_muted = false;
                self.settings
                    .dirty = true;
            }
            Some(SettingRow::ResetHints) => self.reset_dismissed_hints_setting(),
            None =>
            {}
        }
    }
}
