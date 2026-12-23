//! Centralized TUI application configuration (`~/.config/zapret-rs/config.toml`).

/// Path resolution for centralized `config.toml` and referenced `nfqws2.toml` files.
use std::path::{Path, PathBuf};
/// One-time lazy initialization cache for parsing embedded `config/config.toml`.
use std::sync::OnceLock;

/// Deserialization and serialization for centralized `config.toml` sections.
use serde::{Deserialize, Serialize};

/// Shared config directory helper, `~/` expander, daemon overrides, scan enums, and TOML writer.
use crate::tools::{
    DaemonAppOverrides, DomainScope, ScanLevel, default_output_config_path, expand_tilde,
    write_config_nofollow,
};
/// Recursive `import` / `imports` resolution and TOML table merging helper.
use crate::tui::app_config_import::{load_merged_app_table, resolve_import_path};
/// Runtime contextual hint preferences stored under `[hints]` in `config.toml`.
use crate::tui::hints::state::HintsPrefs;
/// Complete remappable keybinding map across global chrome and all seven tabs.
use crate::tui::keybinds::schema::Keybinds;
/// Shared theme override schema and preset/color resolver.
use crate::tui::theme_config::{RawThemeFile, Theme, resolve_theme};
/// Selectable Tab 1 IP mode enum stored inside persistent `[finder]` preferences.
use crate::tui::types::IpMode;

/// Keys exclusive to `nfqws2.toml` used to distinguish `--config nfqws2.toml` from `config.toml`.
const NFQWS2_ONLY_KEYS: &[&str] = &[
    "profiles",
    "qnum",
    "fwmark",
    "intercept",
    "daemon",
    "lua_init",
    "blobs",
    "hostlist_auto_debug",
    "writable",
    "auto_nft",
    "payload_disable",
    "reasm_disable",
    "ctrack_timeouts",
    "ctrack_disable",
    "ipcache_lifetime",
    "ipcache_hostname",
    "server",
    "debug",
    "bind_fix4",
    "bind_fix6",
    "pidfile",
    "chdir",
    "user",
    "uid",
    "lua_gc",
    "control_pass_sample",
    "ssid_filter",
    "ssid_filter_neg",
    "iface_filter",
    "iface_filter_neg",
    "gateway_filter",
    "gateway_filter_neg",
];

/// Relative/tilde path keys normalized against importing `config.toml` parent directories.
pub(crate) const APP_PATH_KEYS: &[&str] =
    &["nfqws2_config", "lua_dir", "control_socket", "autohostlist_debug"];

/// Built-in default centralized TUI config compiled into the binary from `config/config.toml`.
pub const DEFAULT_APP_CONFIG_TOML: &str = include_str!("../../config/config.toml");

/// Keys exclusive to centralized TUI `config.toml`.
const APP_CONFIG_ONLY_KEYS: &[&str] = &[
    "import",
    "imports",
    "nfqws2_config",
    "lua_dir",
    "control_socket",
    "no_nft",
    "mouse",
    "autohostlist_debug",
    "finder",
    "hints",
    "theme",
    "keybinds",
];

/// Persistent Tab 1 (`Strategy Finder`) protocol, IP family, scan level, and scope preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FinderPrefs
{
    /// Enabled HTTP (TCP 80) probing checkbox.
    pub proto_http: bool,
    /// Enabled TLS 1.2 (TCP 443) probing checkbox.
    pub proto_tls12: bool,
    /// Enabled TLS 1.3 (TCP 443) probing checkbox.
    pub proto_tls13: bool,
    /// Enabled HTTP/3 QUIC (UDP 443) probing checkbox.
    pub proto_http3: bool,
    /// Selected IP family (`V4`, `V6`, `Both`).
    pub ip_mode: IpMode,
    /// Selected scan thoroughness (`quick`, `standard`, `force`).
    pub level: ScanLevel,
    /// Stop sweeping once the first working strategy passes for a target.
    pub stop_on_first: bool,
    /// Domain scoping mode used when generating `nfqws2.toml` profiles.
    pub domain_scope: DomainScope,
    /// Emit `circular` multi-strategy failover chains when backup passing strategies exist.
    pub circular: bool,
    /// Network scope filter (`Global`, `CurrentSsid`, `CurrentIface`, `CurrentGateway`) attached on save.
    pub network_scope: crate::tools::NetworkScope,
}

impl Default for FinderPrefs
{
    /// Returns the built-in default Tab 1 scan preferences.
    fn default() -> Self
    {
        Self {
            proto_http: true,
            proto_tls12: true,
            proto_tls13: true,
            proto_http3: true,
            ip_mode: IpMode::V4,
            level: ScanLevel::Quick,
            stop_on_first: true,
            domain_scope: DomainScope::ScannedOnly,
            circular: false,
            network_scope: crate::tools::NetworkScope::Global,
        }
    }
}

/// Combined startup settings loaded from `config.toml` and CLI overrides.
#[derive(Debug, Clone)]
pub struct ResolvedAppConfig
{
    /// Centralized app config path where Tab 7 Settings persists changes.
    pub app_config_path: PathBuf,
    /// Explicit or configured `nfqws2.toml` path to load into Finder/Config/Run tabs.
    pub nfqws2_config: Option<PathBuf>,
    /// Optional configured Lua directory override.
    pub lua_dir: Option<PathBuf>,
    /// Optional configured manual `nftables` toggle override.
    pub no_nft: bool,
    /// Capture terminal mouse clicks and scroll wheel events (`false` preserves native terminal selection).
    pub mouse: bool,
    /// Optional configured daemon Unix control socket override.
    pub control_socket: Option<PathBuf>,
    /// Persistent `config.toml` overrides forwarded into `nfqws2` daemon launches.
    pub daemon_overrides: DaemonAppOverrides,
    /// Persistent Tab 1 Strategy Finder form preferences loaded from `[finder]`.
    pub finder: FinderPrefs,
    /// Persistent contextual hint preferences loaded from `[hints]`.
    pub hints: HintsPrefs,
    /// Active TUI color theme resolved from `--theme` or `[theme]`.
    pub theme: Theme,
    /// Active remappable keymap loaded from `[keybinds.*]` or defaults.
    pub keybinds: Keybinds,
}

impl ResolvedAppConfig
{
    /// Constructs fallback startup defaults purely from typed Rust `Default` structs.
    fn hardcoded_default(app_config_path: PathBuf) -> Self
    {
        Self {
            app_config_path,
            nfqws2_config: None,
            lua_dir: None,
            no_nft: false,
            mouse: true,
            control_socket: None,
            daemon_overrides: DaemonAppOverrides::default(),
            finder: FinderPrefs::default(),
            hints: HintsPrefs::default(),
            theme: Theme::neon(),
            keybinds: Keybinds::default(),
        }
    }

    /// Builds default startup settings from compiled `config/config.toml`, targeted at `app_config_path`.
    fn default_at(app_config_path: PathBuf) -> Self
    {
        static EMBEDDED_DEFAULT: OnceLock<ResolvedAppConfig> = OnceLock::new();
        let base = EMBEDDED_DEFAULT.get_or_init(|| {
            parse_app_config_str(DEFAULT_APP_CONFIG_TOML, PathBuf::new(), None)
                .map(|(cfg, _)| cfg)
                .unwrap_or_else(|_| Self::hardcoded_default(PathBuf::new()))
        });
        let mut resolved = base.clone();
        resolved.app_config_path = app_config_path;
        resolved
    }
}

/// Raw TOML schema accepted from `~/.config/zapret-rs/config.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAppConfigFile
{
    /// Path to the managed `nfqws2.toml` daemon/strategy file (`~/` or relative to `config.toml`).
    nfqws2_config: Option<String>,
    /// Default Lua scripts directory (`~/` or relative to `config.toml`).
    lua_dir: Option<String>,
    /// Start with manual `nftables` mode enabled (`--no-nft`).
    no_nft: Option<bool>,
    /// Enable terminal mouse capture inside the TUI (`false` leaves terminal text selection active).
    mouse: Option<bool>,
    /// Default Unix control socket override (`--control-socket`).
    control_socket: Option<String>,
    /// Optional autohostlist debug log file path (`~/` or relative to `config.toml`).
    autohostlist_debug: Option<String>,
    /// Optional `[finder]` overrides preserving Tab 1 form selections across restarts.
    finder: FinderPrefs,
    /// Optional `[hints]` display mode, dwell delay, and dismissed field keys.
    hints: HintsPrefs,
    /// Optional `[theme]` preset and palette color overrides.
    theme: Option<RawThemeFile>,
    /// Optional `[keybinds.*]` overrides merged on top of built-in defaults.
    keybinds: Keybinds,
}

/// Returns the default centralized TUI config path (`~/.config/zapret-rs/config.toml`).
pub fn default_app_config_path() -> PathBuf
{
    default_output_config_path().with_file_name("config.toml")
}

/// Returns `true` when `input` at `path` represents a centralized `config.toml` rather than `nfqws2.toml`.
pub fn is_centralized_app_config(input: &str, path: &Path) -> bool
{
    if let Ok(table) = toml::from_str::<toml::Table>(input)
    {
        if NFQWS2_ONLY_KEYS
            .iter()
            .any(|k| table.contains_key(*k))
        {
            return false;
        }
        if APP_CONFIG_ONLY_KEYS
            .iter()
            .any(|k| table.contains_key(*k))
        {
            return true;
        }
    }
    path.file_name()
        .and_then(|n| n.to_str())
        == Some("config.toml")
}

/// Parses a centralized `config.toml` string (resolving `import` / `imports` recursively) into settings.
pub fn parse_app_config_str(
    input: &str,
    config_path: PathBuf,
    base_dir: Option<&Path>,
) -> Result<(ResolvedAppConfig, bool), String>
{
    let mut ancestors = Vec::new();
    let merged = load_merged_app_table(input, base_dir, Some(&config_path), &mut ancestors, expand_tilde)?;
    let raw: RawAppConfigFile = RawAppConfigFile::deserialize(toml::Value::Table(merged))
        .map_err(|err| format!("invalid config.toml: {err}"))?;
    let (theme, has_theme) = match raw
        .theme
        .as_ref()
    {
        Some(raw_theme) => (Theme::from_raw(raw_theme)?, true),
        None => (Theme::neon(), false),
    };
    let resolved = ResolvedAppConfig {
        app_config_path: config_path,
        nfqws2_config: raw
            .nfqws2_config
            .as_deref()
            .and_then(|s| resolve_import_path(s, base_dir, expand_tilde)),
        lua_dir: raw
            .lua_dir
            .as_deref()
            .and_then(|s| resolve_import_path(s, base_dir, expand_tilde)),
        no_nft: raw
            .no_nft
            .unwrap_or(false),
        mouse: raw
            .mouse
            .unwrap_or(true),
        control_socket: raw
            .control_socket
            .as_deref()
            .and_then(|s| resolve_import_path(s, base_dir, expand_tilde)),
        daemon_overrides: DaemonAppOverrides {
            autohostlist_debug: raw
                .autohostlist_debug
                .as_deref()
                .and_then(|s| resolve_import_path(s, base_dir, expand_tilde)),
        },
        finder: raw.finder,
        hints: raw.hints,
        theme,
        keybinds: raw.keybinds,
    };
    Ok((resolved, has_theme))
}

/// Re-exported sparse diff-only config generator and surgical saver for tests and callers.
pub use crate::tui::app_config_save::{ensure_default_app_config_file, render_sparse_app_config};

/// Scalar root-level `config.toml` preamble options shared across config renders and surgical saves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppRootOptions<'a>
{
    /// Active or overridden `nfqws2.toml` path (`None` or empty omits it).
    pub nfqws2_config: Option<&'a str>,
    /// Active Lua script directory (`None`, empty, or auto-detected value omits it).
    pub lua_dir: Option<&'a str>,
    /// Manual firewall rule management flag (`--no-nft`).
    pub no_nft: bool,
    /// Optional daemon control IPC socket or loopback endpoint override.
    pub control_socket: Option<&'a Path>,
}

/// Serializes active TUI paths, sparse `[theme]`, and custom `[keybinds.*]` into `config.toml`.
pub fn render_app_config_toml(
    root: AppRootOptions<'_>,
    theme: &Theme,
    keybinds: &Keybinds,
) -> Result<String, String>
{
    render_sparse_app_config(root, Some(*theme), None, keybinds)
}

/// Writes `toml` symlink-safely to `path`.
pub fn save_app_config_to_path(path: &Path, toml: &str) -> Result<(), String>
{
    write_config_nofollow(path, toml).map_err(|err| format!("write {}: {err}", path.display()))
}

/// Options accepted by [`resolve_startup_app_config`] after CLI parsing.
#[derive(Debug, Clone, Default)]
pub struct StartupConfigRequest<'a>
{
    /// Raw `--config` CLI path (auto-detected as `config.toml` or `nfqws2.toml`).
    pub cli_config: Option<&'a Path>,
    /// Explicit `--nfqws2-config` CLI override.
    pub cli_nfqws2_config: Option<&'a Path>,
    /// Explicit `--lua-dir` CLI override.
    pub cli_lua_dir: Option<&'a Path>,
    /// Explicit `--no-nft` CLI flag.
    pub cli_no_nft: bool,
    /// Explicit `--no-mouse` CLI flag disabling terminal mouse capture.
    pub cli_no_mouse: bool,
    /// Explicit `--control-socket` CLI override.
    pub cli_control_socket: Option<&'a Path>,
    /// Explicit `--theme` CLI preset or path override.
    pub cli_theme: Option<&'a str>,
}

/// Resolves centralized `config.toml`, `nfqws2.toml`, and CLI flags together.
pub fn resolve_startup_app_config(req: StartupConfigRequest<'_>) -> (ResolvedAppConfig, Option<String>)
{
    let default_cfg_path = default_app_config_path();
    let mut direct_nfqws2: Option<PathBuf> = None;
    let mut app_cfg_path = default_cfg_path.clone();
    let mut warning: Option<String> = None;

    if let Some(cli_path) = req.cli_config
    {
        match std::fs::read_to_string(cli_path)
        {
            Ok(text) =>
            {
                if is_centralized_app_config(&text, cli_path)
                {
                    app_cfg_path = cli_path.to_path_buf();
                }
                else
                {
                    direct_nfqws2 = Some(cli_path.to_path_buf());
                }
            }
            Err(_)
                if cli_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    == Some("config.toml") =>
            {
                app_cfg_path = cli_path.to_path_buf();
            }
            Err(_) => direct_nfqws2 = Some(cli_path.to_path_buf()),
        }
    }

    let (mut resolved, _) = match std::fs::read_to_string(&app_cfg_path)
    {
        Ok(text) => match parse_app_config_str(&text, app_cfg_path.clone(), app_cfg_path.parent())
        {
            Ok(parsed) => parsed,
            Err(err) =>
            {
                warning = Some(format!("Config {} error: {err}", app_cfg_path.display()));
                (ResolvedAppConfig::default_at(app_cfg_path), false)
            }
        },
        Err(_) => (ResolvedAppConfig::default_at(app_cfg_path), false),
    };

    if let Some(theme_spec) = req.cli_theme
    {
        let (theme, theme_warn) = resolve_theme(theme_spec);
        resolved.theme = theme;
        if theme_warn.is_some()
        {
            warning = theme_warn;
        }
    }

    if let Some(p) = req.cli_nfqws2_config
    {
        resolved.nfqws2_config = Some(p.to_path_buf());
    }
    else if let Some(p) = direct_nfqws2
    {
        resolved.nfqws2_config = Some(p);
    }
    if let Some(p) = req.cli_lua_dir
    {
        resolved.lua_dir = Some(p.to_path_buf());
    }
    if req.cli_no_nft
    {
        resolved.no_nft = true;
    }
    if req.cli_no_mouse
    {
        resolved.mouse = false;
    }
    if let Some(p) = req.cli_control_socket
    {
        resolved.control_socket = Some(p.to_path_buf());
    }

    (resolved, warning)
}
