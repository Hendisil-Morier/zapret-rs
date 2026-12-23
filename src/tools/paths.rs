//! Shared user home directory, tilde expansion, and XDG config/data path helpers.

/// Path construction and root comparison when resolving `$HOME` under `sudo`.
use std::path::{Path, PathBuf};

/// Resolves the invoking user's home directory (`$HOME`/`%USERPROFILE%`, falling back to `getpwuid_r` on Unix).
pub(crate) fn resolve_user_home() -> Option<PathBuf>
{
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty())
    {
        // When invoked via `sudo`, prefer the dropped UID's passwd home over `/root`.
        let sudo_uid = std::env::var("SUDO_UID")
            .ok()
            .and_then(|s| {
                s.parse::<u32>()
                    .ok()
            });
        if sudo_uid.is_none() || Path::new(&home) != Path::new("/root")
        {
            return Some(PathBuf::from(home));
        }
    }
    #[cfg(windows)]
    if let Some(home) = std::env::var_os("USERPROFILE").filter(|h| !h.is_empty())
    {
        return Some(PathBuf::from(home));
    }
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        let uid = std::env::var("SUDO_UID")
            .ok()
            .and_then(|s| {
                s.parse::<u32>()
                    .ok()
            })
            .unwrap_or_else(|| unsafe { libc::geteuid() });
        // SAFETY: `libc::passwd` is C plain-old-data zeroed cleanly before `getpwuid_r` writes into it.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buf = vec![0u8; 4096];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd`, `buf`, and `res` are valid writable buffers matching `getpwuid_r` ABI.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &raw mut pwd,
                buf.as_mut_ptr()
                    .cast(),
                buf.len(),
                &raw mut res,
            )
        };
        if rc == 0
            && !res.is_null()
            && !pwd
                .pw_dir
                .is_null()
        {
            // SAFETY: `pw_dir` points to a NUL-terminated string inside `buf`.
            let cstr = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) };
            if let Ok(s) = cstr.to_str()
                && !s.is_empty()
            {
                return Some(PathBuf::from(s));
            }
        }
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Expands a leading `~` or `~/` path prefix using the invoking user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf
{
    let trimmed = raw.trim();
    if trimmed == "~"
    {
        return resolve_user_home().unwrap_or_else(|| PathBuf::from("~"));
    }
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = resolve_user_home()
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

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

/// Returns the default config path (`$XDG_CONFIG_HOME/zapret-rs/nfqws2.toml` or `~/.config/zapret-rs/nfqws2.toml`).
pub fn default_output_config_path() -> PathBuf
{
    xdg_zapret_dir("XDG_CONFIG_HOME", &[".config"])
        .map(|d| d.join("nfqws2.toml"))
        .unwrap_or_else(|| PathBuf::from("nfqws2.toml"))
}
