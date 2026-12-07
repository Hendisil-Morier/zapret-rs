//! Compile-time bundled `lua/*.lua` scripts, XDG/system path discovery, and fallback extraction.

/// Directory creation, path canonicalization, and unchanged-file checks before overwriting.
use std::fs;
/// Destination filesystem path resolution for discovered and materialized Lua scripts.
use std::path::{Path, PathBuf};

/// Typed Lua startup script entry variant inspected during missing-script recovery.
use crate::config::LuaInitEntry;
/// User home directory lookup and tilde expansion shared with config path resolution.
use crate::tools::strat::interactive::{expand_tilde, resolve_user_home};
/// Symlink-safe file writer using `O_NOFOLLOW` so pre-existing symlinks are never overwritten.
use crate::tools::strat::toml::write_config_nofollow;

/// Core Lua script library embedded into the binary so installations work without an external repo.
pub const BUNDLED_LUA_SCRIPTS: &[(&str, &str)] = &[
    ("zapret-lib.lua", include_str!("../../lua/zapret-lib.lua")),
    ("zapret-antidpi.lua", include_str!("../../lua/zapret-antidpi.lua")),
    ("zapret-auto.lua", include_str!("../../lua/zapret-auto.lua")),
    ("zapret-obfs.lua", include_str!("../../lua/zapret-obfs.lua")),
    ("zapret-pcap.lua", include_str!("../../lua/zapret-pcap.lua")),
    ("zapret-tests.lua", include_str!("../../lua/zapret-tests.lua")),
];

/// Resolves `$<xdg_env>/zapret-rs` or `~/<home_segments>/zapret-rs`.
pub(crate) fn xdg_zapret_dir(xdg_env: &str, home_segments: &[&str]) -> Option<PathBuf>
{
    if let Some(xdg) = std::env::var_os(xdg_env).filter(|v| !v.is_empty())
    {
        return Some(PathBuf::from(xdg).join("zapret-rs"));
    }
    resolve_user_home().map(|mut h| {
        for seg in home_segments
        {
            h.push(seg);
        }
        h.push("zapret-rs");
        h
    })
}

/// Returns the default user Lua directory (`$XDG_DATA_HOME/zapret-rs/lua` or `~/.local/share/zapret-rs/lua`).
pub fn default_user_lua_dir() -> Option<PathBuf>
{
    xdg_zapret_dir("XDG_DATA_HOME", &[".local", "share"]).map(|d| d.join("lua"))
}

/// Returns candidate directories searched for `zapret-lib.lua` and `zapret-antidpi.lua`.
///
/// Relative CWD directories (`./lua`) are intentionally excluded unless passed via `--lua-dir`.
fn candidate_lua_dirs(explicit_dir: Option<&Path>) -> Vec<PathBuf>
{
    if let Some(dir) = explicit_dir
    {
        return vec![expand_tilde(&dir.to_string_lossy())];
    }
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        dirs.push(parent.join("lua"));
        if let Some(prefix) = parent.parent()
        {
            dirs.push(
                prefix
                    .join("share")
                    .join("zapret-rs")
                    .join("lua"),
            );
        }
        if let Some(grand) = parent
            .parent()
            .and_then(Path::parent)
        {
            dirs.push(grand.join("lua"));
        }
    }
    if let Some(user_dir) = default_user_lua_dir()
    {
        dirs.push(user_dir);
    }
    dirs.extend(
        [
            "/usr/local/share/zapret-rs/lua",
            "/usr/share/zapret-rs/lua",
            "/opt/zapret2/lua",
            "/usr/share/zapret2/lua",
        ]
        .map(PathBuf::from),
    );
    dirs
}

/// Auto-detects the first directory containing both `zapret-lib.lua` and `zapret-antidpi.lua`.
pub fn detect_lua_dir(explicit_dir: Option<&Path>) -> Option<PathBuf>
{
    candidate_lua_dirs(explicit_dir)
        .into_iter()
        .find(|dir| {
            dir.join("zapret-lib.lua")
                .is_file()
                && dir
                    .join("zapret-antidpi.lua")
                    .is_file()
        })
}

/// Strips the Windows `\\?\` extended-length prefix from canonicalized paths when present.
pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf
{
    #[cfg(windows)]
    if let Some(s) = path.to_str()
        && let Some(stripped) = s.strip_prefix(r"\\?\")
        && !stripped.starts_with("UNC\\")
    {
        return PathBuf::from(stripped);
    }
    path
}

/// Returns canonical paths to `zapret-lib.lua`, `zapret-antidpi.lua`, and optional `zapret-auto.lua` inside `dir`.
fn canonical_pair(dir: &Path) -> Vec<PathBuf>
{
    let lib = dir.join("zapret-lib.lua");
    let anti = dir.join("zapret-antidpi.lua");
    let auto = dir.join("zapret-auto.lua");
    let mut out = vec![
        strip_windows_verbatim_prefix(fs::canonicalize(&lib).unwrap_or(lib)),
        strip_windows_verbatim_prefix(fs::canonicalize(&anti).unwrap_or(anti)),
    ];
    if auto.is_file()
    {
        out.push(strip_windows_verbatim_prefix(fs::canonicalize(&auto).unwrap_or(auto)));
    }
    out
}

/// Materializes all [`BUNDLED_LUA_SCRIPTS`] into `dir` without following symlinks.
///
/// Unchanged existing files are left untouched so repeated lookups avoid needless disk writes.
pub fn extract_bundled_lua(dir: &Path) -> Result<Vec<PathBuf>, String>
{
    fs::create_dir_all(dir)
        .map_err(|err| format!("failed to create Lua directory '{}': {err}", dir.display()))?;
    let mut written = Vec::with_capacity(BUNDLED_LUA_SCRIPTS.len());
    for &(name, contents) in BUNDLED_LUA_SCRIPTS
    {
        let dest = dir.join(name);
        if fs::read_to_string(&dest)
            .ok()
            .as_deref()
            != Some(contents)
        {
            write_config_nofollow(&dest, contents)
                .map_err(|err| format!("failed to write bundled Lua script '{}': {err}", dest.display()))?;
        }
        written.push(dest);
    }
    Ok(written)
}

/// Resolves canonical paths to `zapret-lib.lua` and `zapret-antidpi.lua`.
///
/// When `explicit_dir` is omitted and no on-disk `lua` directory exists, extracts the bundled
/// Lua scripts into [`default_user_lua_dir`] so installed binaries work without an external repo.
pub fn resolve_lua_scripts(explicit_dir: Option<&Path>) -> Result<Vec<PathBuf>, String>
{
    if let Some(dir) = detect_lua_dir(explicit_dir)
    {
        return Ok(canonical_pair(&dir));
    }
    if explicit_dir.is_none()
        && let Some(bundle_dir) = default_user_lua_dir()
        && extract_bundled_lua(&bundle_dir).is_ok()
    {
        return Ok(canonical_pair(&bundle_dir));
    }
    let checked = candidate_lua_dirs(explicit_dir)
        .iter()
        .map(|p| {
            p.display()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "could not locate zapret-lib.lua and zapret-antidpi.lua (checked: {checked}); pass --lua-dir <PATH>"
    ))
}

/// Returns `true` when `file_name` matches one of the embedded [`BUNDLED_LUA_SCRIPTS`].
fn is_bundled_lua_name(file_name: &str) -> bool
{
    BUNDLED_LUA_SCRIPTS
        .iter()
        .any(|&(name, _)| name == file_name)
}

/// Relocates missing bundled `path` into `active_lua_dir` while leaving existing or custom scripts untouched.
pub fn relocate_missing_lua_in_dir(path: &Path, active_lua_dir: &Path) -> Option<PathBuf>
{
    if path.is_file()
    {
        return None;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())?;
    if !is_bundled_lua_name(name)
    {
        return None;
    }
    let candidate = active_lua_dir.join(name);
    if candidate.is_file()
    {
        return Some(strip_windows_verbatim_prefix(fs::canonicalize(&candidate).unwrap_or(candidate)));
    }
    None
}

/// Resolves active Lua script directory or extracts bundled scripts when `explicit_dir` is absent.
fn resolve_fallback_lua_dir(explicit_dir: Option<&Path>) -> Option<PathBuf>
{
    if let Some(dir) = detect_lua_dir(explicit_dir)
    {
        return Some(dir);
    }
    if explicit_dir.is_none()
        && let Some(bundle_dir) = default_user_lua_dir()
        && extract_bundled_lua(&bundle_dir).is_ok()
    {
        return Some(bundle_dir);
    }
    None
}

/// Rewrites missing bundled [`LuaInitEntry::File`] paths to an existing active `zapret-rs` Lua directory.
pub fn heal_missing_lua_init_entries(entries: &mut [LuaInitEntry], explicit_dir: Option<&Path>) -> bool
{
    let needs_heal = entries
        .iter()
        .any(|entry| {
            matches!(entry, LuaInitEntry::File(p) if !p.is_file()
            && p.file_name().and_then(|n| n.to_str()).is_some_and(is_bundled_lua_name))
        });
    if !needs_heal
    {
        return false;
    }
    let Some(active_dir) = resolve_fallback_lua_dir(explicit_dir)
    else
    {
        return false;
    };
    let mut changed = false;
    for entry in entries.iter_mut()
    {
        if let LuaInitEntry::File(path) = entry
            && let Some(replacement) = relocate_missing_lua_in_dir(path, &active_dir)
        {
            *path = replacement;
            changed = true;
        }
    }
    changed
}

/// Rewrites missing bundled `lua_init` entries in `toml_text` cleanly, returning `None` when none changed.
pub fn heal_missing_lua_init_toml(toml_text: &str, explicit_dir: Option<&Path>) -> Option<String>
{
    let mut root: toml::Table = toml::from_str(toml_text).ok()?;
    let active_dir = resolve_fallback_lua_dir(explicit_dir)?;
    let arr = root
        .get_mut("lua_init")
        .and_then(toml::Value::as_array_mut)?;
    let mut changed = false;
    for item in arr.iter_mut()
    {
        let Some(raw_path) = item.as_str()
        else
        {
            continue;
        };
        if let Some(relocated) = relocate_missing_lua_in_dir(Path::new(raw_path), &active_dir)
        {
            *item = toml::Value::String(
                relocated
                    .to_string_lossy()
                    .into_owned(),
            );
            changed = true;
        }
    }
    if changed { toml::to_string_pretty(&root).ok() } else { None }
}
