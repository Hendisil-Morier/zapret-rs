//! Shared `config.toml` daemon override model and path helpers reused across TUI and headless runners.

/// CLI argument formatting when forwarding overrides to detached `nfqws2 --daemon` processes.
use std::ffi::OsString;
/// Filesystem reads when resolving sibling `config.toml` fallback overrides.
use std::fs;
/// Path types for override log/file destinations.
use std::path::{Path, PathBuf};
/// Subprocess command builder extended cleanly with daemon override flags.
use std::process::Command;

/// Serialization for preserving daemon overrides inside `ReexecSnapshot` and `config.toml`.
use serde::{Deserialize, Serialize};

/// Parsed daemon configuration and CLI overrides updated from `DaemonAppOverrides`.
use crate::config::{AppConfig, CliArgs};
/// Default `nfqws2.toml` path and `~/` home expansion shared across headless and TUI code.
use crate::tools::strat::interactive::{default_output_config_path, expand_tilde};

/// Persistent daemon overrides loaded from `config.toml` and applied onto `nfqws2` launches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonAppOverrides
{
    /// Optional persistent autohostlist debug log path (`autohostlist_debug` in `config.toml`).
    pub autohostlist_debug: Option<PathBuf>,
}

impl DaemonAppOverrides
{
    /// Reads sibling `config.toml` overrides relative to `nfqws2_cfg_path` (or default config directory).
    pub fn load_for_nfqws2_config(nfqws2_cfg_path: Option<&Path>) -> Self
    {
        Self { autohostlist_debug: read_app_autohostlist_debug(nfqws2_cfg_path) }
    }

    /// Applies configured overrides directly onto an in-process `AppConfig` (overriding `nfqws2.toml`).
    pub fn apply_to_app_config(&self, cfg: &mut AppConfig)
    {
        if let Some(dbg) = &self.autohostlist_debug
        {
            cfg.hostlist_auto_debug = Some(dbg.clone());
        }
    }

    /// Applies `config.toml` fallbacks onto `cfg` only when both `nfqws2.toml` and `cli` omit them.
    pub fn apply_fallback_to_app_config(&self, cli: &CliArgs, cfg: &mut AppConfig)
    {
        if cfg
            .hostlist_auto_debug
            .is_none()
            && cli
                .hostlist_auto_debug
                .is_none()
            && let Some(dbg) = &self.autohostlist_debug
        {
            cfg.hostlist_auto_debug = Some(dbg.clone());
        }
    }

    /// Appends CLI flags representing active overrides onto `args`.
    pub fn append_cli_args(&self, args: &mut Vec<OsString>)
    {
        if let Some(dbg) = &self.autohostlist_debug
        {
            args.push("--hostlist-auto-debug".into());
            args.push(
                dbg.as_os_str()
                    .to_owned(),
            );
        }
    }

    /// Appends CLI flags representing active overrides onto subprocess `cmd`.
    pub fn append_to_command(&self, cmd: &mut Command)
    {
        let mut extra = Vec::new();
        self.append_cli_args(&mut extra);
        if !extra.is_empty()
        {
            cmd.args(extra);
        }
    }
}

/// Returns the default `autohostlist_debug.log` path sibling to `nfqws2_config_path` (or default config dir).
pub fn default_autohostlist_debug_path(nfqws2_config_path: Option<&Path>) -> PathBuf
{
    if let Some(cfg_path) = nfqws2_config_path
        && let Some(parent) = cfg_path.parent()
        && !parent
            .as_os_str()
            .is_empty()
    {
        return parent.join("autohostlist_debug.log");
    }
    default_output_config_path().with_file_name("autohostlist_debug.log")
}

/// Reads optional `autohostlist_debug` from `config.toml` sibling to `nfqws2_config_path` for headless daemon fallback.
///
/// Returns `None` when `nfqws2_config_path` is absent so pure CLI invocations never leak host `~/.config` files.
pub fn read_app_autohostlist_debug(nfqws2_config_path: Option<&Path>) -> Option<PathBuf>
{
    let app_cfg_path = nfqws2_config_path?.with_file_name("config.toml");
    let text = fs::read_to_string(&app_cfg_path).ok()?;
    let table: toml::Table = toml::from_str(&text).ok()?;
    let raw = table
        .get("autohostlist_debug")
        .and_then(toml::Value::as_str)?
        .trim();
    if raw.is_empty()
    {
        return None;
    }
    let expanded = expand_tilde(raw);
    if expanded.is_relative()
        && let Some(parent) = app_cfg_path.parent()
        && !parent
            .as_os_str()
            .is_empty()
    {
        return Some(parent.join(expanded));
    }
    Some(expanded)
}
