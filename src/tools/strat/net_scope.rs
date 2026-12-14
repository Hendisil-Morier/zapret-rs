//! Per-network Strategy Finder scoping (`Global`, `CurrentSsid`, `CurrentIface`, `CurrentGateway`).

/// Formatting TOML filter attributes onto scanned `[[profiles]]` blocks.
use std::fmt::Write as _;
/// CLI parsing support for `--network-scope`.
use std::str::FromStr;

/// Serialization so Tab 1's selected `NetworkScope` persists across restarts.
use serde::{Deserialize, Serialize};

/// Canonical colon-separated gateway MAC formatter shared with config validation.
use crate::config::format_mac_address;
/// Live network snapshot providing current SSID, default-route interface, and gateway MAC.
use crate::rawsend::NetworkSnapshot;
/// TOML basic-string quoting shared with the strategy renderer.
use crate::tools::strat::toml::toml_quote;

/// Controls whether Strategy Finder tags generated profiles for the current network or all networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NetworkScope
{
    /// Emit unscoped fallback profiles active across every network.
    #[default]
    Global,
    /// Tag generated profiles with the currently connected Wi-Fi `filter_ssid`.
    CurrentSsid,
    /// Tag generated profiles with the currently active `filter_iface`.
    CurrentIface,
    /// Tag generated profiles with the upstream router `filter_gateway` MAC address.
    CurrentGateway,
}

impl NetworkScope
{
    /// Cycles `Global -> CurrentSsid -> CurrentIface -> CurrentGateway -> Global`.
    pub const fn next(self) -> Self
    {
        /// Unqualified enum variants keeping the cycle expression compact.
        use NetworkScope::{CurrentGateway, CurrentIface, CurrentSsid, Global};
        match self
        {
            Global => CurrentSsid,
            CurrentSsid => CurrentIface,
            CurrentIface => CurrentGateway,
            CurrentGateway => Global,
        }
    }

    /// Returns a compact UI label displayed in TUI forms and status rows.
    pub const fn label(self) -> &'static str
    {
        match self
        {
            Self::Global => "Global (all networks)",
            Self::CurrentSsid => "Current Wi-Fi SSID",
            Self::CurrentIface => "Current Interface",
            Self::CurrentGateway => "Current Gateway MAC",
        }
    }

    /// Returns a canonical CLI/Web API identifier (`"global"`, `"ssid"`, `"iface"`, `"gateway"`).
    pub const fn as_api_str(self) -> &'static str
    {
        match self
        {
            Self::Global => "global",
            Self::CurrentSsid => "ssid",
            Self::CurrentIface => "iface",
            Self::CurrentGateway => "gateway",
        }
    }
}

impl FromStr for NetworkScope
{
    type Err = String;

    /// Parses `"global"`, `"ssid"`, `"iface"`, or `"gateway"` (plus PascalCase names) case-insensitively.
    fn from_str(raw: &str) -> Result<Self, Self::Err>
    {
        match raw
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "global" => Ok(Self::Global),
            "ssid" | "current_ssid" | "currentssid" => Ok(Self::CurrentSsid),
            "iface" | "interface" | "current_iface" | "currentiface" => Ok(Self::CurrentIface),
            "gateway" | "gw" | "current_gateway" | "currentgateway" => Ok(Self::CurrentGateway),
            other =>
            {
                Err(format!("invalid network scope '{other}' (expected global, ssid, iface, or gateway)"))
            }
        }
    }
}

/// Concrete captured network attributes applied onto generated `nfqws2.toml` profiles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveNetworkTarget
{
    /// Selected scoping mode determining which `filter_*` key to emit.
    pub mode: NetworkScope,
    /// Active default-route interface name (`filter_iface`), when targeted.
    pub iface: Option<String>,
    /// Active Wi-Fi SSID (`filter_ssid`), when targeted.
    pub ssid: Option<String>,
    /// Active gateway MAC (`filter_gateway`), when targeted.
    pub gateway_mac: Option<[u8; 6]>,
}

impl ActiveNetworkTarget
{
    /// Resolves a concrete [`ActiveNetworkTarget`] from a live [`NetworkSnapshot`], failing if absent.
    pub fn from_snapshot(mode: NetworkScope, snap: &NetworkSnapshot) -> Result<Self, String>
    {
        match mode
        {
            NetworkScope::Global => Ok(Self::default()),
            NetworkScope::CurrentSsid =>
            {
                let ssid = snap
                    .primary_ssid
                    .clone()
                    .or_else(|| {
                        snap.interfaces
                            .iter()
                            .find_map(|i| i.ssid.clone())
                    })
                    .filter(|s| {
                        !s.trim()
                            .is_empty()
                    })
                    .ok_or_else(|| {
                        "No active Wi-Fi SSID detected; switch Network Scope to Interface, Gateway, or Global"
                            .to_owned()
                    })?;
                Ok(Self { mode, iface: None, ssid: Some(ssid), gateway_mac: None })
            }
            NetworkScope::CurrentIface =>
            {
                let iface = snap
                    .primary_iface
                    .clone()
                    .or_else(|| {
                        snap.interfaces
                            .iter()
                            .find_map(|i| {
                                (!i.ifname
                                    .trim()
                                    .is_empty())
                                .then(|| {
                                    i.ifname
                                        .clone()
                                })
                            })
                    })
                    .filter(|s| {
                        !s.trim()
                            .is_empty()
                    })
                    .ok_or_else(|| {
                        "No active default-route interface detected; switch Network Scope to Global"
                            .to_owned()
                    })?;
                Ok(Self { mode, iface: Some(iface), ssid: None, gateway_mac: None })
            }
            NetworkScope::CurrentGateway =>
            {
                let gateway_mac = snap
                    .primary_gateway_mac
                    .or_else(|| {
                        snap.interfaces
                            .iter()
                            .find_map(|i| i.gateway_mac)
                    })
                    .ok_or_else(|| {
                        "No default gateway MAC detected in neighbor cache; run traffic first or use Global"
                            .to_owned()
                    })?;
                Ok(Self { mode, iface: None, ssid: None, gateway_mac: Some(gateway_mac) })
            }
        }
    }

    /// Returns `None` for the global scope (no filters to tag) and `Some(self)` for concrete network scopes.
    pub fn into_scoped(self) -> Option<Self>
    {
        (self.mode != NetworkScope::Global).then_some(self)
    }

    /// Formats a short human-readable badge summarizing the resolved target (`"SSID: Home5G"`, etc.).
    pub fn summary_badge(&self) -> String
    {
        match self.mode
        {
            NetworkScope::Global => "Global".to_owned(),
            NetworkScope::CurrentSsid => format!(
                "SSID: {}",
                self.ssid
                    .as_deref()
                    .unwrap_or("none")
            ),
            NetworkScope::CurrentIface => format!(
                "Iface: {}",
                self.iface
                    .as_deref()
                    .unwrap_or("none")
            ),
            NetworkScope::CurrentGateway => format!(
                "GW: {}",
                self.gateway_mac
                    .map_or_else(|| "none".to_owned(), format_mac_address)
            ),
        }
    }

    /// Formats the TOML filter property line(s) emitted inside each generated `[[profiles]]` block.
    pub fn toml_filter_lines(&self) -> Vec<String>
    {
        let mut lines = Vec::new();
        if let Some(ssid) = &self.ssid
        {
            lines.push(format!("filter_ssid = [{}]", toml_quote(ssid)));
        }
        if let Some(iface) = &self.iface
        {
            lines.push(format!("filter_iface = [{}]", toml_quote(iface)));
        }
        if let Some(mac) = self.gateway_mac
        {
            lines.push(format!("filter_gateway = [{}]", toml_quote(&format_mac_address(mac))));
        }
        lines
    }
}

/// Inserts `target`'s `filter_ssid`/`filter_iface`/`filter_gateway` lines into every `[[profiles]]` table.
pub fn inject_network_scope_toml(toml_text: &str, target: &ActiveNetworkTarget) -> String
{
    let filter_lines = target.toml_filter_lines();
    if filter_lines.is_empty()
    {
        return toml_text.to_owned();
    }
    let mut out = String::with_capacity(toml_text.len() + 64);
    for line in toml_text.lines()
    {
        let _ = writeln!(out, "{line}");
        if line.starts_with("filter_l3 = ")
        {
            for fl in &filter_lines
            {
                let _ = writeln!(out, "{fl}");
            }
        }
    }
    out
}
