//! Sparse diff-only `config.toml` serialization and comment-preserving surgical updates.

/// Filesystem checks for sibling `theme.toml` imports during surgical saves.
use std::path::Path;

/// Shared `nfqws2.toml` default path, `~/` expander, and auto-detected Lua folder check.
use crate::tools::{default_output_config_path, detect_lua_dir, expand_tilde};
/// Theme and config table constructors for sparse TOML diffing.
use crate::tui::app_config::{FinderPrefs, ResolvedAppConfig, parse_app_config_str, save_app_config_to_path};
/// Path expansion and imported fragment classification helpers.
use crate::tui::app_config_import::resolve_import_path;
/// Runtime contextual hint preferences serialized sparsely into `[hints]`.
use crate::tui::hints_state::HintsPrefs;
/// Keybinding schema compared against built-in defaults before serializing.
use crate::tui::keybind_schema::Keybinds;
/// Palette slot formatter and built-in baseline preset lookup.
use crate::tui::theme_config::{Theme, format_color};
/// Comment-preserving TOML preamble and section splicing helpers.
use crate::tui::toml_splice::{
    replace_sections, strip_root_assignments, update_root_scalars, update_single_root_string_scalar,
};

/// Header written on freshly auto-generated `config.toml` files.
const SPARSE_HEADER: &str = "# zapret-rs TUI configuration (~/.config/zapret-rs/config.toml)\n\
# Manage settings in Tab 7 (Settings) or edit directly. Supports `import = \"./theme.toml\"`.\n\n";

/// Builds a minimal `[theme]` TOML table containing `preset` and only customized color overrides.
pub(crate) fn sparse_theme_table(theme: Theme) -> toml::Table
{
    let base_name = if theme.name == "custom" { "neon" } else { theme.name };
    let base = Theme::from_preset(base_name).unwrap_or_else(Theme::neon);
    let mut tbl = toml::Table::new();
    tbl.insert("preset".to_owned(), toml::Value::String(base_name.to_owned()));
    for (key, cur, def) in [
        ("accent", theme.accent, base.accent),
        ("accent_bright", theme.accent_bright, base.accent_bright),
        ("frame", theme.frame, base.frame),
        ("info", theme.info, base.info),
        ("ok", theme.ok, base.ok),
        ("ok_bright", theme.ok_bright, base.ok_bright),
        ("warn", theme.warn, base.warn),
        ("warn_bright", theme.warn_bright, base.warn_bright),
        ("err", theme.err, base.err),
        ("err_bright", theme.err_bright, base.err_bright),
        ("special", theme.special, base.special),
        ("special_bright", theme.special_bright, base.special_bright),
        ("text", theme.text, base.text),
        ("subtle", theme.subtle, base.subtle),
        ("muted", theme.muted, base.muted),
        ("highlight_bg", theme.highlight_bg, base.highlight_bg),
    ]
    {
        if cur != def
        {
            tbl.insert(key.to_owned(), toml::Value::String(format_color(cur)));
        }
    }
    tbl
}

/// Serializes `value` into a TOML table for sparse diffing against built-in defaults.
fn serialize_toml_table<T: serde::Serialize + ?Sized>(value: &T) -> Option<toml::Table>
{
    toml::Value::try_from(value)
        .ok()?
        .as_table()
        .cloned()
}

/// Builds a minimal TOML table containing only fields of `value` differing from `T::default()`.
pub(crate) fn sparse_diff_table<T: serde::Serialize + Default>(value: &T) -> Option<toml::Table>
{
    let cur = serialize_toml_table(value)?;
    let def = serialize_toml_table(&T::default())?;
    let mut out = toml::Table::new();
    for (k, v) in cur
    {
        if def.get(&k) != Some(&v)
        {
            out.insert(k, v);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Serializes `[section]` wrapped under its header when `value` differs from `T::default()`.
fn format_sparse_section<T: serde::Serialize + Default>(
    section: &str,
    value: &T,
) -> Result<Option<String>, String>
{
    let Some(tbl) = sparse_diff_table(value)
    else
    {
        return Ok(None);
    };
    let mut wrap = toml::Table::new();
    wrap.insert(section.to_owned(), toml::Value::Table(tbl));
    let s = toml::to_string_pretty(&wrap).map_err(|e| format!("serialize [{section}] failed: {e}"))?;
    Ok(Some(
        s.trim_end()
            .to_owned(),
    ))
}

/// Returns a `[keybinds]` table containing only sections and actions that differ from defaults.
pub(crate) fn sparse_keybinds_table(keybinds: &Keybinds) -> Option<toml::Table>
{
    let cur = serialize_toml_table(keybinds)?;
    let def = serialize_toml_table(&Keybinds::default())?;
    let mut out = toml::Table::new();
    for (sec, val) in cur
    {
        let Some(sec_tbl) = val.as_table()
        else
        {
            continue;
        };
        let def_tbl = def
            .get(&sec)
            .and_then(toml::Value::as_table);
        let mut diff_sec = toml::Table::new();
        for (k, v) in sec_tbl
        {
            let matches_default = def_tbl.and_then(|d| d.get(k)) == Some(v);
            if !matches_default
            {
                diff_sec.insert(k.clone(), v.clone());
            }
        }
        if !diff_sec.is_empty()
        {
            out.insert(sec, toml::Value::Table(diff_sec));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Optional `[finder]` and `[hints]` preference sections passed into sparse config saves.
#[derive(Debug, Clone, Copy, Default)]
pub struct PersistentPrefs<'a>
{
    /// Tab 1 Finder options (`None` preserves existing `[finder]` on surgical updates).
    pub finder: Option<&'a FinderPrefs>,
    /// Contextual hint preferences (`None` preserves existing `[hints]` on surgical updates).
    pub hints: Option<&'a HintsPrefs>,
    /// Persistent `autohostlist_debug` log path (`None` preserves existing, `Some(None)` clears, `Some(Some(p))` sets).
    pub autohostlist_debug: Option<Option<&'a Path>>,
}

/// Formats active settings concisely using grouped `[finder]` and `[hints]` preferences.
#[allow(clippy::too_many_arguments)]
pub fn render_sparse_app_config_with_prefs(
    nfqws2_config: Option<&str>,
    lua_dir: Option<&str>,
    no_nft: bool,
    control_socket: Option<&Path>,
    prefs: PersistentPrefs<'_>,
    theme: Option<Theme>,
    import_path: Option<&str>,
    keybinds: &Keybinds,
) -> Result<String, String>
{
    let mut root = toml::Table::new();
    if let Some(imp) = import_path.filter(|s| {
        !s.trim()
            .is_empty()
    })
    {
        root.insert("import".to_owned(), toml::Value::String(imp.to_owned()));
    }
    if let Some(cfg) = nfqws2_config
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        root.insert("nfqws2_config".to_owned(), toml::Value::String(cfg.to_owned()));
    }
    if let Some(lua) = explicit_lua_dir(lua_dir)
    {
        root.insert("lua_dir".to_owned(), toml::Value::String(lua.to_owned()));
    }
    if no_nft
    {
        root.insert("no_nft".to_owned(), toml::Value::Boolean(true));
    }
    if let Some(sock) = control_socket
    {
        root.insert(
            "control_socket".to_owned(),
            toml::Value::String(
                sock.display()
                    .to_string(),
            ),
        );
    }
    if let Some(Some(dbg)) = prefs.autohostlist_debug
    {
        root.insert(
            "autohostlist_debug".to_owned(),
            toml::Value::String(
                dbg.display()
                    .to_string(),
            ),
        );
    }
    if let Some(f) = prefs.finder
        && let Some(tbl) = sparse_diff_table(f)
    {
        root.insert("finder".to_owned(), toml::Value::Table(tbl));
    }
    if let Some(h) = prefs.hints
        && let Some(tbl) = sparse_diff_table(h)
    {
        root.insert("hints".to_owned(), toml::Value::Table(tbl));
    }
    if let Some(t) = theme
    {
        root.insert("theme".to_owned(), toml::Value::Table(sparse_theme_table(t)));
    }
    if let Some(kb) = sparse_keybinds_table(keybinds)
    {
        root.insert("keybinds".to_owned(), toml::Value::Table(kb));
    }
    let body = toml::to_string_pretty(&root).map_err(|err| format!("serialize config.toml failed: {err}"))?;
    Ok(format!("{SPARSE_HEADER}{body}"))
}

/// Formats active settings concisely (omitting defaults, uncustomized keybinds, and default Finder prefs).
#[allow(clippy::too_many_arguments)]
pub fn render_sparse_app_config_with_finder(
    nfqws2_config: Option<&str>,
    lua_dir: Option<&str>,
    no_nft: bool,
    control_socket: Option<&Path>,
    finder: Option<&FinderPrefs>,
    theme: Option<Theme>,
    import_path: Option<&str>,
    keybinds: &Keybinds,
) -> Result<String, String>
{
    render_sparse_app_config_with_prefs(
        nfqws2_config,
        lua_dir,
        no_nft,
        control_socket,
        PersistentPrefs { finder, hints: None, autohostlist_debug: None },
        theme,
        import_path,
        keybinds,
    )
}

/// Formats active settings concisely (omitting defaults and uncustomized keybinds).
pub fn render_sparse_app_config(
    nfqws2_config: Option<&str>,
    lua_dir: Option<&str>,
    no_nft: bool,
    control_socket: Option<&Path>,
    theme: Option<Theme>,
    import_path: Option<&str>,
    keybinds: &Keybinds,
) -> Result<String, String>
{
    render_sparse_app_config_with_finder(
        nfqws2_config,
        lua_dir,
        no_nft,
        control_socket,
        None,
        theme,
        import_path,
        keybinds,
    )
}

/// Returns `lua_dir` only when set and different from the auto-detected system Lua directory.
fn explicit_lua_dir(lua_dir: Option<&str>) -> Option<&str>
{
    let trimmed = lua_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let auto = detect_lua_dir(None).map(|p| {
        p.display()
            .to_string()
    });
    if auto.as_deref() == Some(trimmed) { None } else { Some(trimmed) }
}

/// Creates a lean first-run `config.toml` when missing, importing `./theme.toml` if present.
pub fn ensure_default_app_config_file(resolved: &ResolvedAppConfig, active_lua_dir: &str) -> Option<String>
{
    let path = &resolved.app_config_path;
    if path.exists()
        || path
            .symlink_metadata()
            .is_ok()
    {
        return None;
    }
    let default_nfq = default_output_config_path()
        .display()
        .to_string();
    let import_theme = path
        .with_file_name("theme.toml")
        .exists();
    let rendered = render_sparse_app_config_with_prefs(
        Some(&default_nfq),
        Some(active_lua_dir),
        resolved.no_nft,
        resolved
            .control_socket
            .as_deref(),
        PersistentPrefs {
            finder: None,
            hints: None,
            autohostlist_debug: Some(
                resolved
                    .daemon_overrides
                    .autohostlist_debug
                    .as_deref(),
            ),
        },
        (!import_theme).then_some(resolved.theme),
        import_theme.then_some("./theme.toml"),
        &resolved.keybinds,
    );
    rendered
        .and_then(|toml| save_app_config_to_path(path, &toml))
        .err()
}

/// Saves Tab 7 settings sparsely (preserving omitted `[finder]` / `[hints]` sections unless passed).
#[allow(clippy::too_many_arguments)]
pub fn save_settings_surgically_with_prefs(
    app_cfg_path: &Path,
    nfqws2_config: &str,
    lua_dir: &str,
    no_nft: bool,
    control_socket: Option<&Path>,
    prefs: PersistentPrefs<'_>,
    theme: Theme,
    keybinds: &Keybinds,
) -> Result<String, String>
{
    let Ok(existing) = std::fs::read_to_string(app_cfg_path)
    else
    {
        let fresh = render_sparse_app_config_with_prefs(
            Some(nfqws2_config),
            Some(lua_dir),
            no_nft,
            control_socket,
            prefs,
            Some(theme),
            None,
            keybinds,
        )?;
        save_app_config_to_path(app_cfg_path, &fresh)?;
        return Ok(format!("Saved {}", app_cfg_path.display()));
    };

    let (imported_theme_path, has_inline_theme) = detect_theme_storage(&existing, app_cfg_path.parent());
    let pending_theme = if let Some(theme_path) = imported_theme_path
        && !has_inline_theme
    {
        let theme_toml = toml::to_string_pretty(&sparse_theme_table(theme))
            .map_err(|e| format!("serialize theme failed: {e}"))?;
        let fname = theme_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("theme.toml");
        let note_suffix = format!(" (+ {fname})");
        Some((theme_path, theme_toml, note_suffix))
    }
    else
    {
        None
    };

    let write_inline_theme = pending_theme.is_none();
    let mut strip_prefixes = vec!["keybinds"];
    if prefs
        .finder
        .is_some()
    {
        strip_prefixes.push("finder");
    }
    if prefs
        .hints
        .is_some()
    {
        strip_prefixes.push("hints");
    }
    if write_inline_theme
    {
        strip_prefixes.push("theme");
    }

    let stripped = strip_root_assignments(&existing, &strip_prefixes);
    let mut updated = update_root_scalars(
        &stripped,
        nfqws2_config.trim(),
        explicit_lua_dir(Some(lua_dir)),
        no_nft,
        control_socket,
        prefs.autohostlist_debug,
    );

    if let Some(f) = prefs.finder
    {
        let finder_block = format_sparse_section("finder", f)?;
        updated = replace_sections(&updated, |h| h == "finder", finder_block.as_deref());
    }
    if let Some(h) = prefs.hints
    {
        let hints_block = format_sparse_section("hints", h)?;
        updated = replace_sections(&updated, |hdr| hdr == "hints", hints_block.as_deref());
    }

    if write_inline_theme
    {
        let mut wrap = toml::Table::new();
        wrap.insert("theme".to_owned(), toml::Value::Table(sparse_theme_table(theme)));
        let block = toml::to_string_pretty(&wrap).map_err(|e| format!("serialize [theme] failed: {e}"))?;
        updated = replace_sections(&updated, |h| h == "theme", Some(block.trim_end()));
    }

    let kb_block = match sparse_keybinds_table(keybinds)
    {
        Some(kb_tbl) =>
        {
            let mut wrap = toml::Table::new();
            wrap.insert("keybinds".to_owned(), toml::Value::Table(kb_tbl));
            let s = toml::to_string_pretty(&wrap).map_err(|e| format!("serialize [keybinds] failed: {e}"))?;
            Some(
                s.trim_end()
                    .to_owned(),
            )
        }
        None => None,
    };
    updated =
        replace_sections(&updated, |h| h == "keybinds" || h.starts_with("keybinds."), kb_block.as_deref());

    parse_app_config_str(&updated, app_cfg_path.to_path_buf(), app_cfg_path.parent())?;
    let mut note = String::new();
    if let Some((theme_path, theme_toml, theme_note)) = pending_theme
    {
        save_app_config_to_path(&theme_path, &theme_toml)?;
        note = theme_note;
    }
    save_app_config_to_path(app_cfg_path, &updated)?;
    Ok(format!("Saved {}{}", app_cfg_path.display(), note))
}

/// Saves Tab 7 settings sparsely (preserving `[finder]` unless `finder` is passed explicitly).
#[allow(clippy::too_many_arguments)]
pub fn save_settings_surgically_with_finder(
    app_cfg_path: &Path,
    nfqws2_config: &str,
    lua_dir: &str,
    no_nft: bool,
    control_socket: Option<&Path>,
    finder: Option<&FinderPrefs>,
    theme: Theme,
    keybinds: &Keybinds,
) -> Result<String, String>
{
    save_settings_surgically_with_prefs(
        app_cfg_path,
        nfqws2_config,
        lua_dir,
        no_nft,
        control_socket,
        PersistentPrefs { finder, hints: None, autohostlist_debug: None },
        theme,
        keybinds,
    )
}

/// Saves Tab 7 settings sparsely, preserving comments, `import` lines, `[finder]`, and `theme.toml`.
pub fn save_settings_surgically(
    app_cfg_path: &Path,
    nfqws2_config: &str,
    lua_dir: &str,
    no_nft: bool,
    control_socket: Option<&Path>,
    theme: Theme,
    keybinds: &Keybinds,
) -> Result<String, String>
{
    save_settings_surgically_with_finder(
        app_cfg_path,
        nfqws2_config,
        lua_dir,
        no_nft,
        control_socket,
        None,
        theme,
        keybinds,
    )
}

/// Persists only one sparse `[section]` block inside `app_cfg_path`, preserving all other sections.
fn save_section_only<T: serde::Serialize + Default>(
    app_cfg_path: &Path,
    section: &str,
    value: &T,
) -> Result<(), String>
{
    let section_block = format_sparse_section(section, value)?;
    let Ok(existing) = std::fs::read_to_string(app_cfg_path)
    else
    {
        let Some(block) = section_block
        else
        {
            return Ok(());
        };
        let content = format!("{SPARSE_HEADER}{block}\n");
        return save_app_config_to_path(app_cfg_path, &content);
    };
    let stripped = strip_root_assignments(&existing, &[section]);
    let updated = replace_sections(&stripped, |h| h == section, section_block.as_deref());
    if updated == existing
    {
        return Ok(());
    }
    parse_app_config_str(&updated, app_cfg_path.to_path_buf(), app_cfg_path.parent())?;
    save_app_config_to_path(app_cfg_path, &updated)
}

/// Persists only the `[finder]` section inside `app_cfg_path` while preserving all other sections.
pub(crate) fn save_finder_prefs_only(app_cfg_path: &Path, finder: &FinderPrefs) -> Result<(), String>
{
    save_section_only(app_cfg_path, "finder", finder)
}

/// Persists only the `[hints]` section inside `app_cfg_path` while preserving all other sections.
pub fn save_hints_prefs_only(app_cfg_path: &Path, hints: &HintsPrefs) -> Result<(), String>
{
    save_section_only(app_cfg_path, "hints", hints)
}

/// Persists only the root `autohostlist_debug` path inside `app_cfg_path`, preserving all other keys and sections.
pub fn save_autohostlist_debug_only(app_cfg_path: &Path, debug_path: Option<&Path>) -> Result<(), String>
{
    let val_owned = debug_path.map(|p| {
        p.display()
            .to_string()
    });
    let Ok(existing) = std::fs::read_to_string(app_cfg_path)
    else
    {
        let Some(raw) = val_owned
        else
        {
            return Ok(());
        };
        let rendered = update_single_root_string_scalar(SPARSE_HEADER, "autohostlist_debug", Some(&raw));
        return save_app_config_to_path(app_cfg_path, &rendered);
    };
    let updated = update_single_root_string_scalar(&existing, "autohostlist_debug", val_owned.as_deref());
    if updated == existing
    {
        return Ok(());
    }
    parse_app_config_str(&updated, app_cfg_path.to_path_buf(), app_cfg_path.parent())?;
    save_app_config_to_path(app_cfg_path, &updated)
}

/// Extracts `import` / `imports` path strings from a TOML table.
fn import_specs_in_table(tbl: &toml::Table) -> Vec<&str>
{
    match tbl
        .get("import")
        .or_else(|| tbl.get("imports"))
    {
        Some(toml::Value::String(s)) => vec![s.as_str()],
        Some(toml::Value::Array(arr)) => arr
            .iter()
            .filter_map(toml::Value::as_str)
            .collect(),
        _ => Vec::new(),
    }
}

/// Detects whether `existing` targets a standalone imported `theme.toml` (`[theme].import` or root)
/// and whether `config.toml` carries inline `[theme]` color/preset overrides.
fn detect_theme_storage(existing: &str, base_dir: Option<&Path>) -> (Option<std::path::PathBuf>, bool)
{
    let Ok(tbl) = toml::from_str::<toml::Table>(existing)
    else
    {
        return (None, false);
    };
    if let Some(theme_tbl) = tbl
        .get("theme")
        .and_then(toml::Value::as_table)
    {
        let has_inline = theme_tbl
            .keys()
            .any(|k| k != "import" && k != "imports");
        if !has_inline
        {
            for spec in import_specs_in_table(theme_tbl)
            {
                if let Some(path) = resolve_import_path(spec, base_dir, expand_tilde)
                {
                    return (Some(path), false);
                }
            }
        }
        return (None, has_inline);
    }
    for spec in import_specs_in_table(&tbl)
    {
        let Some(path) = resolve_import_path(spec, base_dir, expand_tilde)
        else
        {
            continue;
        };
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(sub) = toml::from_str::<toml::Table>(&text)
            && sub.contains_key("preset")
            && !sub.contains_key("keybinds")
        {
            return (Some(path), false);
        }
    }
    (None, false)
}
