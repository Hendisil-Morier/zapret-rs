//! Declarative Tab 7 (`Settings`) option descriptors unifying render, edit, reset, hint, and copy behavior.

/// Path helpers shared across Tab 7 option edit seeds, commits, and resets.
use crate::tools::{
    default_autohostlist_debug_path, default_output_config_path, detect_lua_dir, expand_tilde,
};
/// Contextual hint enum bound 1:1 to each `SETTING_SPECS` entry.
use crate::tui::hints::HintId;
/// Contextual hint mode enum checked for highlight and reset behavior.
use crate::tui::hints_state::HintsMode;
/// Mutable top-level TUI state read and mutated by option descriptors.
use crate::tui::state::AppState;
/// Color theme preset type used when resetting `ThemePreset`.
use crate::tui::theme_config::Theme;

/// Control behavior of one Tab 7 `App Options` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingKind
{
    /// Inline text path editor (`Enter`/`Space` opens editor, `r`/`Del` clears or restores default).
    Path,
    /// Immediate toggle, cycle, or action invoked directly on `Enter`/`Space`.
    Action,
}

/// Declarative descriptor unifying display, editing, reset, contextual hints, and copy for one Tab 7 row.
pub(crate) struct SettingSpec
{
    /// Display label and `config.toml` key shown in Tab 7's left pane.
    pub label: &'static str,
    /// Contextual `[hints]` entry associated with this row.
    pub hint: HintId,
    /// Interactive control behavior (`Path` vs `Action`).
    pub kind: SettingKind,
    /// Formats the current display value string.
    pub display: fn(&AppState) -> String,
    /// Returns `true` when the rendered value should use warning highlight emphasis.
    pub highlight: fn(&AppState) -> bool,
    /// Returns initial text seeded into the inline path editor for [`SettingKind::Path`].
    pub edit_seed: fn(&AppState) -> String,
    /// Applies a committed inline string (for [`SettingKind::Path`]) or runs the row action.
    pub apply: fn(&mut AppState, String),
    /// Resets this row back to its built-in default.
    pub reset: fn(&mut AppState),
    /// Returns `(copy_label, value)` for `Ctrl+y` clipboard copy, or `None` when not copyable.
    pub copy: fn(&AppState) -> Option<(&'static str, String)>,
}

/// Default empty seed for [`SettingKind::Action`] rows.
fn no_seed(_: &AppState) -> String
{
    String::new()
}

/// Default false highlight predicate for standard rows.
fn no_highlight(_: &AppState) -> bool
{
    false
}

/// Default `None` copy handler for non-copyable boolean/action rows.
fn no_copy(_: &AppState) -> Option<(&'static str, String)>
{
    None
}

/// Ordered Tab 7 option descriptors aligned 1:1 with [`SettingRow::ALL`].
pub(crate) const SETTING_SPECS: &[SettingSpec] = &[
    SettingSpec {
        label: "theme.preset",
        hint: HintId::SettingsTheme,
        kind: SettingKind::Action,
        display: |s| {
            s.theme
                .name
                .to_owned()
        },
        highlight: no_highlight,
        edit_seed: no_seed,
        apply: |s, _| {
            s.theme = s
                .theme
                .next_preset();
            s.settings
                .dirty = true;
            let save_key = s
                .keybinds
                .settings
                .save
                .primary_label();
            s.status_banner = format!("Selected theme '{}' (press '{save_key}' to save).", s.theme.name);
        },
        reset: |s| {
            s.theme = Theme::neon();
            s.settings
                .dirty = true;
        },
        copy: |s| {
            Some((
                "theme preset",
                s.theme
                    .name
                    .to_owned(),
            ))
        },
    },
    SettingSpec {
        label: "nfqws2_config",
        hint: HintId::SettingsNfqws2Config,
        kind: SettingKind::Path,
        display: |s| {
            s.finder
                .output_path
                .clone()
        },
        highlight: no_highlight,
        edit_seed: |s| {
            s.finder
                .output_path
                .clone()
        },
        apply: |s, val| {
            s.finder
                .output_path = if val.is_empty()
            {
                default_output_config_path()
                    .display()
                    .to_string()
            }
            else
            {
                val
            };
            let expanded = expand_tilde(
                &s.finder
                    .output_path,
            );
            if let Ok(text) = std::fs::read_to_string(&expanded)
            {
                s.set_active_toml(text);
            }
            s.settings
                .dirty = true;
        },
        reset: |s| {
            s.finder
                .output_path = default_output_config_path()
                .display()
                .to_string();
            s.settings
                .dirty = true;
        },
        copy: |s| {
            Some((
                "nfqws2_config path",
                s.finder
                    .output_path
                    .clone(),
            ))
        },
    },
    SettingSpec {
        label: "lua_dir",
        hint: HintId::SettingsLuaDir,
        kind: SettingKind::Path,
        display: |s| {
            if s.finder
                .lua_dir_input
                .is_empty()
            {
                "(auto)".to_owned()
            }
            else
            {
                s.finder
                    .lua_dir_input
                    .clone()
            }
        },
        highlight: no_highlight,
        edit_seed: |s| {
            s.finder
                .lua_dir_input
                .clone()
        },
        apply: |s, val| {
            s.finder
                .lua_dir_input = val;
            s.settings
                .dirty = true;
        },
        reset: |s| {
            s.finder
                .lua_dir_input = detect_lua_dir(None).map_or_else(String::new, |p| {
                p.display()
                    .to_string()
            });
            s.settings
                .dirty = true;
        },
        copy: |s| {
            (!s.finder
                .lua_dir_input
                .trim()
                .is_empty())
            .then(|| {
                (
                    "lua_dir path",
                    s.finder
                        .lua_dir_input
                        .clone(),
                )
            })
        },
    },
    SettingSpec {
        label: "no_nft",
        hint: HintId::SettingsNoNft,
        kind: SettingKind::Action,
        display: |s| if s.finder.no_nft { "true (manual)" } else { "false (auto)" }.to_owned(),
        highlight: |s| s.finder.no_nft,
        edit_seed: no_seed,
        apply: |s, _| {
            s.finder.no_nft = !s.finder.no_nft;
            s.settings
                .dirty = true;
        },
        reset: |s| {
            s.finder.no_nft = false;
            s.settings
                .dirty = true;
        },
        copy: no_copy,
    },
    SettingSpec {
        label: "control_socket",
        hint: HintId::SettingsControlSocket,
        kind: SettingKind::Path,
        display: |s| {
            s.run
                .control_socket_override
                .as_ref()
                .map_or_else(
                    || "(auto)".to_owned(),
                    |p| {
                        p.display()
                            .to_string()
                    },
                )
        },
        highlight: no_highlight,
        edit_seed: |s| {
            s.run
                .control_socket_override
                .as_ref()
                .map_or_else(String::new, |p| {
                    p.display()
                        .to_string()
                })
        },
        apply: |s, val| {
            s.run
                .control_socket_override = (!val.is_empty()).then(|| expand_tilde(&val));
            s.settings
                .dirty = true;
        },
        reset: |s| {
            s.run
                .control_socket_override = None;
            s.settings
                .dirty = true;
        },
        copy: |s| {
            s.run
                .control_socket_override
                .as_ref()
                .map(|p| {
                    (
                        "control_socket path",
                        p.display()
                            .to_string(),
                    )
                })
        },
    },
    SettingSpec {
        label: "hints.mode",
        hint: HintId::SettingsHintsMode,
        kind: SettingKind::Action,
        display: |s| {
            s.hints
                .prefs
                .mode
                .label()
                .to_owned()
        },
        highlight: |s| {
            s.hints
                .prefs
                .mode
                == HintsMode::Off
        },
        edit_seed: no_seed,
        apply: |s, _| s.cycle_hints_mode_setting(),
        reset: |s| {
            s.hints
                .prefs
                .mode = HintsMode::Auto;
            s.hints
                .session_muted = false;
            s.settings
                .dirty = true;
        },
        copy: |s| {
            Some((
                "hints mode",
                s.hints
                    .prefs
                    .mode
                    .label()
                    .to_owned(),
            ))
        },
    },
    SettingSpec {
        label: "hints.dismissed",
        hint: HintId::SettingsResetHints,
        kind: SettingKind::Action,
        display: |s| {
            format!(
                "{} hidden (Enter resets)",
                s.hints
                    .prefs
                    .dismissed
                    .len()
            )
        },
        highlight: no_highlight,
        edit_seed: no_seed,
        apply: |s, _| s.reset_dismissed_hints_setting(),
        reset: |s| s.reset_dismissed_hints_setting(),
        copy: no_copy,
    },
    SettingSpec {
        label: "autohostlist_debug",
        hint: HintId::SettingsAutohostlistDebug,
        kind: SettingKind::Path,
        display: |s| {
            s.daemon_overrides
                .autohostlist_debug
                .as_ref()
                .map_or_else(
                    || "(off)".to_owned(),
                    |p| {
                        p.display()
                            .to_string()
                    },
                )
        },
        highlight: |s| {
            s.daemon_overrides
                .autohostlist_debug
                .is_some()
        },
        edit_seed: |s| {
            s.daemon_overrides
                .autohostlist_debug
                .as_ref()
                .map_or_else(
                    || {
                        default_autohostlist_debug_path(Some(&expand_tilde(
                            &s.finder
                                .output_path,
                        )))
                        .display()
                        .to_string()
                    },
                    |p| {
                        p.display()
                            .to_string()
                    },
                )
        },
        apply: |s, val| {
            s.daemon_overrides
                .autohostlist_debug = (!val.is_empty()).then(|| expand_tilde(&val));
            s.settings
                .dirty = true;
        },
        reset: |s| {
            s.daemon_overrides
                .autohostlist_debug = None;
            s.settings
                .dirty = true;
        },
        copy: |s| {
            s.daemon_overrides
                .autohostlist_debug
                .as_ref()
                .map(|p| {
                    (
                        "autohostlist_debug path",
                        p.display()
                            .to_string(),
                    )
                })
        },
    },
];
