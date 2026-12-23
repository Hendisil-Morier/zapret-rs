//! Contextual TUI hint catalog embedded from `config/hints.toml` with optional user overrides.

/// Borrow-or-allocate return type avoiding heap copies when hint bodies contain no `{key:...}` tokens.
use std::borrow::Cow;
/// Ordered map storing compiled defaults and optional runtime user hint overrides by [`HintId`].
use std::collections::BTreeMap;
/// Filesystem paths for resolving optional `~/.config/zapret-rs/hints.toml` user overrides.
use std::path::{Path, PathBuf};

/// Deserialize trait for optional user-supplied `hints.toml` overrides.
use serde::Deserialize;

/// Default config directory helper reused to locate `~/.config/zapret-rs/hints.toml`.
use crate::tools::default_output_config_path;
/// Active remappable keybindings used to expand `{key:section.field}` tokens inside hints.
use crate::tui::keybinds::schema::Keybinds;

/// Built-in contextual hint catalog compiled directly into the binary from `config/hints.toml`.
pub const DEFAULT_HINTS_TOML: &str = include_str!("../../../config/hints.toml");

/// Generates [`HintId`], [`HintId::ALL`], [`HintId::key`], and [`HintId::from_key`] from one table.
macro_rules! hint_ids {
    (
        $(
            $(#[$doc:meta])*
            $Variant:ident => $key:literal
        ),+ $(,)?
    ) => {
        /// Stable contextual help identifier covering every hint-enabled TUI field and panel.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum HintId
        {
            $(
                $(#[$doc])*
                $Variant,
            )+
        }

        impl HintId
        {
            /// Complete ordered list of every contextual hint identifier supported by the TUI.
            pub const ALL: &'static [Self] = &[
                $( Self::$Variant, )+
            ];

            /// Returns the stable dotted `"section.field"` TOML key matching this hint variant.
            pub const fn key(self) -> &'static str
            {
                match self
                {
                    $( Self::$Variant => $key, )+
                }
            }

            /// Resolves a dotted `"section.field"` TOML key into its [`HintId`], or `None` when unknown.
            pub fn from_key(key: &str) -> Option<Self>
            {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|id| id.key() == key)
            }
        }
    };
}

hint_ids! {
    /// Tab 1 target hostnames text input.
    FinderDomains => "finder.domains",
    /// Tab 1 plaintext HTTP probe checkbox.
    FinderProtoHttp => "finder.proto_http",
    /// Tab 1 TLS 1.2 probe checkbox.
    FinderProtoTls12 => "finder.proto_tls12",
    /// Tab 1 TLS 1.3 probe checkbox.
    FinderProtoTls13 => "finder.proto_tls13",
    /// Tab 1 HTTP/3 QUIC probe checkbox.
    FinderProtoHttp3 => "finder.proto_http3",
    /// Tab 1 IP family cycle option (`4` / `6` / `46`).
    FinderIpMode => "finder.ip_mode",
    /// Tab 1 sweep catalog thoroughness option.
    FinderLevel => "finder.level",
    /// Tab 1 early-stop checkbox.
    FinderStopOnFirst => "finder.stop_on_first",
    /// Tab 1 manual packet filter toggle.
    FinderNoNft => "finder.no_nft",
    /// Tab 1 Lua directory path field.
    FinderLuaDir => "finder.lua_dir",
    /// Tab 1 generated `nfqws2.toml` output path field.
    FinderOutputPath => "finder.output_path",
    /// Tab 1 generated profile domain scope option.
    FinderDomainScope => "finder.domain_scope",
    /// Tab 1 multi-strategy circular failover toggle.
    FinderCircular => "finder.circular",
    /// Tab 1 per-network filter scope selector.
    FinderNetworkScope => "finder.network_scope",
    /// Tab 1 right-top Results summary table panel.
    FinderResults => "finder.results",
    /// Tab 1 right-bottom Live Scan Log panel.
    FinderLog => "finder.log",
    /// Tab 2 Packet Inspector table panel.
    RunInspector => "run.inspector",
    /// Tab 2 Daemon Log feed panel.
    RunLog => "run.log",
    /// Tab 3 active `nfqws2.toml` preview panel.
    ConfigToml => "config.toml",
    /// Tab 3 temporary packet filter script preview panel.
    ConfigNft => "config.nft",
    /// Tab 4 Before / After Speed Check view.
    SpeedSummary => "speed.summary",
    /// Tab 5 Privileges component check row.
    StatusPrivileges => "status.privileges",
    /// Tab 5 Packet Driver component check row.
    StatusDriver => "status.packet_driver",
    /// Tab 5 Lua Scripts component check row.
    StatusLua => "status.lua_scripts",
    /// Tab 5 Probe (`curl`) component check row.
    StatusProbe => "status.probe_curl",
    /// Tab 5 DNS / DoH Resolver check row and preset controls.
    StatusDns => "status.dns_resolver",
    /// Tab 5 Active Profile Config check row.
    StatusConfig => "status.config",
    /// Tab 5 Daemon & IPC check row.
    StatusDaemonIpc => "status.daemon_ipc",
    /// Tab 5 Embedded Web UI check row.
    StatusWebUi => "status.web_ui",
    /// Tab 5 Strategy Scan summary row.
    StatusStrategyScan => "status.strategy_scan",
    /// Tab 5 Speed Test summary row.
    StatusSpeedTest => "status.speed_test",
    /// Tab 5 Active Network discovery row.
    StatusNetwork => "status.network",
    /// Tab 6 Auto Hostlist learned domains column.
    HostlistAuto => "hostlist.auto",
    /// Tab 6 Blacklist excluded domains column.
    HostlistBlacklist => "hostlist.blacklist",
    /// Tab 7 Color Theme preset selector row.
    SettingsTheme => "settings.theme",
    /// Tab 7 default `nfqws2.toml` path option row.
    SettingsNfqws2Config => "settings.nfqws2_config",
    /// Tab 7 default Lua directory option row.
    SettingsLuaDir => "settings.lua_dir",
    /// Tab 7 default manual packet filter option row.
    SettingsNoNft => "settings.no_nft",
    /// Tab 7 default daemon control socket option row.
    SettingsControlSocket => "settings.control_socket",
    /// Tab 7 contextual hint popup mode option row.
    SettingsHintsMode => "settings.hints_mode",
    /// Tab 7 action row restoring permanently dismissed hints.
    SettingsResetHints => "settings.reset_hints",
    /// Tab 7 persistent `autohostlist_debug` log path option row.
    SettingsAutohostlistDebug => "settings.autohostlist_debug",
    /// Tab 7 interactive Keybindings remapping pane.
    SettingsKeybinds => "settings.keybinds",
    /// Tab 6 onboarding panel shown when `nfqws2.toml` has no active profiles yet.
    HostlistUnconfigured => "hostlist.unconfigured",
}

/// Resolved `(title, body)` copy displayed inside a contextual hint popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintEntry
{
    /// Concise heading shown inside the popup frame title bar.
    pub title: String,
    /// Explanatory body text (may include `{key:section.field}` placeholders resolved at render time).
    pub body: String,
}

/// Partial `[section.field]` TOML table parsed from `config/hints.toml` or a user override file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawHintEntry
{
    /// Optional title override replacing the compiled default heading.
    title: Option<String>,
    /// Optional body override replacing the compiled default description.
    body: Option<String>,
}

/// Nested TOML representation matching `[section.field]` headers in `config/hints.toml`.
type RawHintSections = BTreeMap<String, BTreeMap<String, RawHintEntry>>;

/// Loaded contextual hint catalog combining compiled defaults with any runtime user overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintCatalog
{
    /// Indexed hint text entries stored by [`HintId`].
    entries: BTreeMap<HintId, HintEntry>,
}

impl Default for HintCatalog
{
    /// Loads the compiled-in `config/hints.toml` baseline without touching disk.
    fn default() -> Self
    {
        Self::embedded()
    }
}

impl HintCatalog
{
    /// Parses the compiled-in `config/hints.toml` resource cleanly with fail-safe empty fallback.
    pub fn embedded() -> Self
    {
        let mut catalog = Self { entries: BTreeMap::new() };
        let _ = catalog.merge_toml_str(DEFAULT_HINTS_TOML);
        catalog
    }

    /// Loads compiled defaults and overlays `override_path` if present on disk.
    ///
    /// Returns the catalog plus an optional human-readable warning when an existing override file
    /// fails to read or contains invalid TOML / unknown hint keys.
    pub fn load_with_override(override_path: Option<&Path>) -> (Self, Option<String>)
    {
        let mut catalog = Self::embedded();
        let Some(path) = override_path
        else
        {
            return (catalog, None);
        };
        if !path.exists()
        {
            return (catalog, None);
        }
        let text = match std::fs::read_to_string(path)
        {
            Ok(raw) => raw,
            Err(err) => return (catalog, Some(format!("Hints file {} unreadable: {err}", path.display()))),
        };
        let mut staged = catalog.clone();
        match staged.merge_toml_str(&text)
        {
            Ok(_) =>
            {
                catalog = staged;
                (catalog, None)
            }
            Err(err) => (catalog, Some(format!("Hints file {} ignored: {err}", path.display()))),
        }
    }

    /// Merges `[section.field]` entries from `toml_src` over existing entries, rejecting unknown keys.
    pub fn merge_toml_str(&mut self, toml_src: &str) -> Result<usize, String>
    {
        let parsed: RawHintSections =
            toml::from_str(toml_src).map_err(|err| format!("invalid hints TOML: {err}"))?;
        let mut applied = 0usize;
        for (sec, fields) in parsed
        {
            for (field, raw) in fields
            {
                let full_key = format!("{sec}.{field}");
                let id =
                    HintId::from_key(&full_key).ok_or_else(|| format!("unknown hint key '{full_key}'"))?;
                let existing = self
                    .entries
                    .get(&id);
                let title = raw
                    .title
                    .or_else(|| existing.map(|e| e.title.clone()))
                    .unwrap_or_default();
                let body = raw
                    .body
                    .or_else(|| existing.map(|e| e.body.clone()))
                    .unwrap_or_default();
                self.entries
                    .insert(id, HintEntry { title, body });
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Looks up the active [`HintEntry`] for `id`, returning `None` if absent.
    pub fn get(&self, id: HintId) -> Option<&HintEntry>
    {
        self.entries
            .get(&id)
    }
}

/// Returns the default optional user hints override path (`~/.config/zapret-rs/hints.toml`).
pub fn default_hints_override_path() -> PathBuf
{
    default_output_config_path().with_file_name("hints.toml")
}

/// Expands `{key:section.field}` placeholders inside `text` using active `keybinds`.
///
/// Unknown keybind IDs keep their literal `{key:...}` token untouched so malformed overrides
/// never erase visible documentation.
pub fn resolve_key_placeholders<'a>(text: &'a str, keybinds: &Keybinds) -> Cow<'a, str>
{
    if !text.contains("{key:")
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{key:")
    {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + 5..];
        let Some(end) = after_prefix.find('}')
        else
        {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let key_id = after_prefix[..end].trim();
        if let Some(binding) = keybinds.lookup(key_id)
        {
            out.push_str(&binding.primary_label());
        }
        else
        {
            out.push_str(&rest[start..start + 5 + end + 1]);
        }
        rest = &after_prefix[end + 1..];
    }
    out.push_str(rest);
    Cow::Owned(out)
}
