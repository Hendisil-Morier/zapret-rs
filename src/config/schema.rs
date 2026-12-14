//! Top-level TOML configuration file deserialization into validated [`AppConfig`] structures.

/// Ordered key-value maps for named custom blobs.
use std::collections::BTreeMap;
/// Filesystem reader for TOML config files.
use std::fs;
/// File path and borrowed path types for resolving relative config references.
use std::path::{Path, PathBuf};

/// Serde `Deserialize` macro for strict top-level TOML schema parsing.
use serde::Deserialize;

/// Hex and file binary blob loaders.
use crate::config::blobs::{load_file_blob, parse_hex_blob};
/// Typed configuration parsing and validation errors.
use crate::config::error::ConfigError;
/// L7 payload disable bitmask parser (`--payload-disable`, `--reasm-disable`).
use crate::config::l7::parse_l7_disable_mask;
/// Validated runtime application configuration, startup script variants, control socket, and writable mode.
use crate::config::model::{AppConfig, ControlSocketConfig, LuaInitEntry, WritableDirConfig};
/// Global SSID, interface, and gateway MAC network filter parsers.
use crate::config::net_filter::{GatewayFilter, NameFilter};
/// Per-profile TOML schema and validated [`crate::config::DesyncProfile`] builder.
use crate::config::profile_schema::{RawProfile, build_profile};
/// Conntrack timeout parser for TOML `ctrack_timeouts`.
use crate::config::runtime_cfg::parse_timeouts;

/// Raw TOML `lua_init` item supporting a script path or an inline chunk table (`{ inline = "..." }`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawLuaInit
{
    /// Path to a Lua script file loaded at startup.
    File(PathBuf),
    /// Inline Lua source snippet (`{ inline = "..." }`).
    Inline
    {
        /// Lua source code executed directly at startup.
        inline: String,
    },
}

/// Raw TOML `[blobs]` entry supporting inline hex (`"0x..."`) or file slice (`{ file = "...", offset = 0 }`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawBlobSpec
{
    /// Hex-encoded byte sequence.
    Hex(String),
    /// Disk file and byte start offset.
    File
    {
        /// Path to the binary blob file.
        file: PathBuf,
        /// Optional starting byte offset within `file`.
        #[serde(default)]
        offset: u64,
    },
}

/// Raw TOML `writable` setting accepting boolean enablement or a custom directory path.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawWritable
{
    /// Boolean flag (`true` uses `$TMPDIR/zapret-rs` or `/tmp/zapret-rs`, `false` disables).
    Enabled(bool),
    /// Explicit writable directory path string (empty string selects the default path).
    Path(PathBuf),
}

/// Raw TOML `control_socket` setting accepting boolean enablement or explicit socket path.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawControlSocket
{
    /// Boolean flag (`true` selects default socket path, `false` disables).
    Enabled(bool),
    /// Explicit Unix socket path or `"off"`/`"none"`/`"default"`.
    Path(String),
}

/// Top-level TOML configuration file structure (`nfqws2.toml`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig
{
    /// Netfilter queue number (`--qnum`).
    qnum: Option<u16>,
    /// Desync firewall mark bitmask (`--fwmark`).
    fwmark: Option<u32>,
    /// Enable IPv4 `SO_BINDTODEVICE` routing fixup (`--bind-fix4`).
    bind_fix4: Option<bool>,
    /// Enable IPv6 `SO_BINDTODEVICE` routing fixup (`--bind-fix6`).
    bind_fix6: Option<bool>,
    /// Enable server-side direction semantics (`--server`).
    server: Option<bool>,
    /// Enable verbose debug logging (`--debug`).
    debug: Option<bool>,
    /// Enable NFQUEUE interception (`--intercept`).
    intercept: Option<bool>,
    /// Fork into background daemon mode (`--daemon`).
    daemon: Option<bool>,
    /// PID file path (`--pidfile`).
    pidfile: Option<PathBuf>,
    /// Working directory set on startup (`--chdir`).
    chdir: Option<PathBuf>,
    /// Target username for privilege drop (`--user`).
    user: Option<String>,
    /// Explicit numeric UID[:GID,...] specification for privilege drop (`--uid`).
    uid: Option<String>,
    /// Forced Lua GC interval in seconds (`--lua-gc`).
    lua_gc: Option<u64>,
    /// Colon-delimited conntrack stage timeouts `S:E:F[:U]` (`--ctrack-timeouts`).
    ctrack_timeouts: Option<String>,
    /// Disable internal connection tracking (`--ctrack-disable`).
    ctrack_disable: Option<bool>,
    /// IPCache entry lifetime in seconds (`--ipcache-lifetime`).
    ipcache_lifetime: Option<u32>,
    /// Enable DNS response domain-to-IP caching (`--ipcache-hostname`).
    ipcache_hostname: Option<bool>,
    /// L7 payloads excluded from detection (`--payload-disable`).
    #[serde(default)]
    payload_disable: Vec<String>,
    /// L7 payloads excluded from client-side reassembly (`--reasm-disable`).
    #[serde(default)]
    reasm_disable: Vec<String>,
    /// Autohostlist failure debug log path (`--hostlist-auto-debug`).
    hostlist_auto_debug: Option<PathBuf>,
    /// Optional writable Lua directory specification (`--writable`).
    writable: Option<RawWritable>,
    /// Unix control socket toggle or path (`--control-socket`).
    control_socket: Option<RawControlSocket>,
    /// Sampling divisor for `PASS` packets streamed over the control socket (`0` disables PASS).
    control_pass_sample: Option<u64>,
    /// Automatically manage and remove the temporary `zapret_strat_finder` `nftables` table (`--nft`).
    auto_nft: Option<bool>,
    /// Ordered list of startup Lua scripts or inline chunks.
    #[serde(default)]
    lua_init: Vec<RawLuaInit>,
    /// Global Wi-Fi SSID filter enabling packet processing only on matching networks.
    #[serde(default)]
    ssid_filter: Vec<String>,
    /// Invert positive `ssid_filter` matches.
    ssid_filter_neg: Option<bool>,
    /// Global network interface filter restricting packet processing to matching interfaces.
    #[serde(default)]
    iface_filter: Vec<String>,
    /// Invert positive `iface_filter` matches.
    iface_filter_neg: Option<bool>,
    /// Global default-gateway MAC filter restricting packet processing to matching gateways.
    #[serde(default)]
    gateway_filter: Vec<String>,
    /// Invert positive `gateway_filter` matches.
    gateway_filter_neg: Option<bool>,
    /// Custom Lua binary blobs merged over built-in defaults.
    #[serde(default)]
    blobs: BTreeMap<String, RawBlobSpec>,
    /// Ordered strategy profiles evaluated per packet.
    #[serde(default)]
    profiles: Vec<RawProfile>,
}

impl AppConfig
{
    /// Parses and validates an [`AppConfig`] from TOML text, resolving relative paths from `base_dir`.
    pub fn from_toml_str(input: &str, base_dir: Option<&Path>) -> Result<Self, ConfigError>
    {
        let raw: RawConfig = toml::from_str(input)?;
        let mut cfg = Self::default();
        apply_scalar_fields(&mut cfg, &raw, base_dir)?;

        cfg.lua_init = raw
            .lua_init
            .into_iter()
            .map(|entry| match entry
            {
                RawLuaInit::File(path) => LuaInitEntry::File(resolve_path(path, base_dir)),
                RawLuaInit::Inline { inline } => LuaInitEntry::Inline(inline),
            })
            .collect();

        for (name, spec) in raw.blobs
        {
            let trimmed = name.trim();
            if trimmed.is_empty()
            {
                return Err(ConfigError::Validation("blob name cannot be empty".to_owned()));
            }
            let data = match spec
            {
                RawBlobSpec::Hex(hex) => parse_hex_blob(trimmed, &hex)?,
                RawBlobSpec::File { file, offset } =>
                {
                    let resolved = resolve_path(file, base_dir);
                    load_file_blob(trimmed, &resolved, offset)?
                }
            };
            cfg.blobs
                .insert(trimmed.to_owned(), data);
        }

        let mut next_index = 1u32;
        for raw_profile in raw.profiles
        {
            if raw_profile.skip
            {
                continue;
            }
            cfg.profiles
                .push(build_profile(next_index, raw_profile, base_dir)?);
            next_index = next_index.saturating_add(1);
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads, parses, and validates a TOML configuration file from `path`.
    pub fn from_toml_file(path: &Path) -> Result<Self, ConfigError>
    {
        let content = fs::read_to_string(path)
            .map_err(|source| ConfigError::Io { path: path.to_path_buf(), source })?;
        Self::from_toml_str(&content, path.parent())
    }
}

/// Copies each matching or renamed `Option<T>` scalar field from `$src` into `$dst` when `Some`.
macro_rules! copy_some_fields
{
    ($src:expr => $dst:expr; $($field:ident),+ $(,)?) =>
    {
        $(
            $crate::config::schema::assign_some(&mut $dst.$field, $src.$field);
        )+
    };
    ($src:expr => $dst:expr; $($src_field:ident => $dst_field:ident),+ $(,)?) =>
    {
        $(
            $crate::config::schema::assign_some(&mut $dst.$dst_field, $src.$src_field);
        )+
    };
}
/// Exposes `copy_some_fields!` to sibling configuration schema modules under `crate::config`.
pub(super) use copy_some_fields;

/// Applies top-level scalar, path, conntrack, ipcache, and L7 disable options from `raw`.
fn apply_scalar_fields(
    cfg: &mut AppConfig,
    raw: &RawConfig,
    base_dir: Option<&Path>,
) -> Result<(), ConfigError>
{
    copy_some_fields!(
        raw => cfg;
        qnum, fwmark, bind_fix4, bind_fix6, server, debug, intercept, daemon, lua_gc,
        control_pass_sample, auto_nft,
    );
    cfg.pidfile = raw
        .pidfile
        .clone()
        .map(|p| resolve_path(p, base_dir));
    cfg.chdir = raw
        .chdir
        .clone()
        .map(|p| resolve_path(p, base_dir));
    cfg.user = raw
        .user
        .clone();
    cfg.uid = raw.uid.clone();
    if let Some(timeouts) = raw
        .ctrack_timeouts
        .as_deref()
    {
        cfg.conntrack
            .timeouts = parse_timeouts(timeouts)?;
    }
    assign_some(
        &mut cfg
            .conntrack
            .disable,
        raw.ctrack_disable,
    );
    assign_some(
        &mut cfg
            .ipcache
            .lifetime_sec,
        raw.ipcache_lifetime,
    );
    assign_some(
        &mut cfg
            .ipcache
            .hostname,
        raw.ipcache_hostname,
    );
    if !raw
        .payload_disable
        .is_empty()
    {
        cfg.payload_disable = parse_l7_disable_mask(&raw.payload_disable)?;
    }
    if !raw
        .reasm_disable
        .is_empty()
    {
        cfg.reasm_disable = parse_l7_disable_mask(&raw.reasm_disable)?;
    }
    cfg.hostlist_auto_debug = raw
        .hostlist_auto_debug
        .clone()
        .map(|p| resolve_path(p, base_dir));
    cfg.writable = match &raw.writable
    {
        Some(RawWritable::Enabled(true)) => Some(WritableDirConfig::Default),
        Some(RawWritable::Enabled(false)) | None => None,
        Some(RawWritable::Path(path))
            if path
                .as_os_str()
                .is_empty() =>
        {
            Some(WritableDirConfig::Default)
        }
        Some(RawWritable::Path(path)) =>
        {
            Some(WritableDirConfig::Custom(resolve_path(path.clone(), base_dir)))
        }
    };
    cfg.control_socket = match &raw.control_socket
    {
        None => ControlSocketConfig::Auto,
        Some(RawControlSocket::Enabled(true)) => ControlSocketConfig::Default,
        Some(RawControlSocket::Enabled(false)) => ControlSocketConfig::Disabled,
        Some(RawControlSocket::Path(raw_val)) => parse_control_socket_str(raw_val, base_dir)?,
    };
    cfg.ssid_filter = NameFilter::parse_names(
        &raw.ssid_filter,
        raw.ssid_filter_neg
            .unwrap_or(false),
        "ssid_filter",
    )?;
    cfg.iface_filter = NameFilter::parse_names(
        &raw.iface_filter,
        raw.iface_filter_neg
            .unwrap_or(false),
        "iface_filter",
    )?;
    cfg.gateway_filter = GatewayFilter::parse_macs(
        &raw.gateway_filter,
        raw.gateway_filter_neg
            .unwrap_or(false),
    )?;
    Ok(())
}

/// Overwrites `dst` with `src` when `Some`.
pub(super) fn assign_some<T>(dst: &mut T, src: Option<T>)
{
    if let Some(val) = src
    {
        *dst = val;
    }
}

/// Overwrites `dst` with a cloned `src` value when `src` is `Some`.
pub(super) fn assign_cloned_some<T: Clone>(dst: &mut Option<T>, src: &Option<T>)
{
    if let Some(val) = src
    {
        *dst = Some(val.clone());
    }
}

/// Parses a string `control_socket` value (`"off"`/`"default"` or path) for CLI and TOML callers.
pub(super) fn parse_control_socket_str(
    raw: &str,
    base_dir: Option<&Path>,
) -> Result<ControlSocketConfig, ConfigError>
{
    let trimmed = raw.trim();
    if trimmed.is_empty()
    {
        return Err(ConfigError::Validation(
            "control_socket path cannot be empty (use \"off\" to disable)".to_owned(),
        ));
    }
    match trimmed
        .to_ascii_lowercase()
        .as_str()
    {
        "off" | "none" | "false" | "0" => Ok(ControlSocketConfig::Disabled),
        "default" | "auto" | "true" | "1" => Ok(ControlSocketConfig::Default),
        _ => Ok(ControlSocketConfig::Custom(resolve_path(PathBuf::from(trimmed), base_dir))),
    }
}

/// Resolves relative file paths against `base_dir` when present.
pub(super) fn resolve_path(path: PathBuf, base_dir: Option<&Path>) -> PathBuf
{
    if path.is_relative()
        && let Some(dir) = base_dir
    {
        return dir.join(path);
    }
    path
}
