//! Declarative Tab 7 (`Settings`) option descriptors unifying render, edit, reset, hint, and copy behavior.

/// Optional filesystem paths edited by `control_socket` and `autohostlist_debug` rows.
use std::path::PathBuf;

/// Path helpers shared across Tab 7 option edit seeds, commits, and resets.
use crate::tools::{
    default_autohostlist_debug_path, default_output_config_path, detect_lua_dir, expand_tilde,
};
/// Contextual hint enum bound 1:1 to each `SETTING_SPECS` entry.
use crate::tui::hints::HintId;
/// Contextual hint mode enum checked for highlight and reset behavior.
use crate::tui::hints::state::HintsMode;
/// Mutable top-level TUI state read and mutated by option descriptors.
use crate::tui::state::AppState;
/// Color theme preset type used when resetting `ThemePreset`.
use crate::tui::theme::config::Theme;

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

/// Formats an optional override path, falling back to `empty_label` when unset.
fn display_opt_path(slot: Option<&PathBuf>, empty_label: &str) -> String
{
    slot.map_or_else(
        || empty_label.to_owned(),
        |p| {
            p.display()
                .to_string()
        },
    )
}

/// Stores an optional override path from Tab 7 inline input and marks Settings dirty.
fn apply_opt_path(slot: &mut Option<PathBuf>, val: &str, dirty: &mut bool)
{
    *slot = (!val.is_empty()).then(|| expand_tilde(val));
    *dirty = true;
}

/// Clears an optional override path back to `None` and marks Settings dirty.
fn reset_opt_path(slot: &mut Option<PathBuf>, dirty: &mut bool)
{
    *slot = None;
    *dirty = true;
}

/// Extracts `(copy_label, path)` for Tab 7 optional path overrides.
fn copy_opt_path(slot: Option<&PathBuf>, label: &'static str) -> Option<(&'static str, String)>
{
    slot.map(|p| {
        (
            label,
            p.display()
                .to_string(),
        )
    })
}

/// Formats or seeds the `control_socket` override row (`empty_label` when unset).
fn ctrl_sock_display(s: &AppState, empty_label: &str) -> String
{
    display_opt_path(
        s.run
            .control_socket_override
            .as_ref(),
        empty_label,
    )
}

/// Updates or clears `control_socket_override` and marks Settings dirty.
fn ctrl_sock_apply(s: &mut AppState, val: &str)
{
    apply_opt_path(
        &mut s
            .run
            .control_socket_override,
        val,
        &mut s
            .settings
            .dirty,
    );
}

/// Resets `control_socket_override` back to auto-detection.
fn ctrl_sock_reset(s: &mut AppState)
{
    reset_opt_path(
        &mut s
            .run
            .control_socket_override,
        &mut s
            .settings
            .dirty,
    );
}

/// Formats `autohostlist_debug` default seed beside `nfqws2.toml` when unset.
fn debug_log_seed(s: &AppState) -> String
{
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
}

/// Updates or clears `autohostlist_debug` and marks Settings dirty.
fn debug_log_apply(s: &mut AppState, val: &str)
{
    apply_opt_path(
        &mut s
            .daemon_overrides
            .autohostlist_debug,
        val,
        &mut s
            .settings
            .dirty,
    );
}

/// Clears `autohostlist_debug` back to off.
fn debug_log_reset(s: &mut AppState)
{
    reset_opt_path(
        &mut s
            .daemon_overrides
            .autohostlist_debug,
        &mut s
            .settings
            .dirty,
    );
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
        display: |s| ctrl_sock_display(s, "(auto)"),
        highlight: no_highlight,
        edit_seed: |s| ctrl_sock_display(s, ""),
        apply: |s, val| ctrl_sock_apply(s, &val),
        reset: ctrl_sock_reset,
        copy: |s| {
            copy_opt_path(
                s.run
                    .control_socket_override
                    .as_ref(),
                "control_socket path",
            )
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
            display_opt_path(
                s.daemon_overrides
                    .autohostlist_debug
                    .as_ref(),
                "(off)",
            )
        },
        highlight: |s| {
            s.daemon_overrides
                .autohostlist_debug
                .is_some()
        },
        edit_seed: debug_log_seed,
        apply: |s, val| debug_log_apply(s, &val),
        reset: debug_log_reset,
        copy: |s| {
            copy_opt_path(
                s.daemon_overrides
                    .autohostlist_debug
                    .as_ref(),
                "autohostlist_debug path",
            )
        },
    },
];
