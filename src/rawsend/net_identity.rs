//! Rate-limited 1 Hz live network identity cache (Wi-Fi SSID, interface, default gateway MAC).

/// Network match input and canonical MAC formatter shared across engine and UI status views.
use crate::config::{NetworkMatchInput, format_mac_address};

/// Per-interface discovered L2/L3 network metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceNetworkInfo
{
    /// Kernel interface index (`if_nametoindex` on Linux, `MIB_IF_ROW2.InterfaceIndex` on Windows).
    pub ifindex: u32,
    /// Human-readable interface name (`"wlan0"`, `"eth0"`, `"Wi-Fi"`, etc.).
    pub ifname: String,
    /// Associated Wi-Fi SSID when connected on an 802.11 interface.
    pub ssid: Option<String>,
    /// Upstream default-gateway Ethernet MAC address when resolved via ARP/NDP neighbor cache.
    pub gateway_mac: Option<[u8; 6]>,
    /// `true` when this interface currently owns a lowest-metric default route.
    pub is_default_route: bool,
}

/// Complete point-in-time snapshot of all active interfaces and the primary upstream connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkSnapshot
{
    /// Active interfaces enriched with optional SSID, gateway MAC, and default-route ownership.
    pub interfaces: Vec<InterfaceNetworkInfo>,
    /// Primary default-route or first connected interface name.
    pub primary_iface: Option<String>,
    /// Wi-Fi SSID bound to [`Self::primary_iface`], if wireless.
    pub primary_ssid: Option<String>,
    /// Upstream gateway MAC bound to [`Self::primary_iface`], if resolved.
    pub primary_gateway_mac: Option<[u8; 6]>,
}

impl NetworkSnapshot
{
    /// Recomputes `primary_iface`, `primary_ssid`, and `primary_gateway_mac` from `interfaces`.
    pub fn finalize(mut self) -> Self
    {
        let best_idx = self
            .interfaces
            .iter()
            .position(|i| {
                i.is_default_route
                    && i.ssid
                        .is_some()
            })
            .or_else(|| {
                self.interfaces
                    .iter()
                    .position(|i| i.is_default_route)
            })
            .or_else(|| {
                self.interfaces
                    .iter()
                    .position(|i| {
                        i.ssid
                            .is_some()
                            || i.gateway_mac
                                .is_some()
                    })
            });
        if let Some(idx) = best_idx
            && let Some(best) = self
                .interfaces
                .get(idx)
        {
            self.primary_iface = (!best
                .ifname
                .is_empty())
            .then(|| {
                best.ifname
                    .clone()
            });
            self.primary_ssid = best
                .ssid
                .clone();
            self.primary_gateway_mac = best.gateway_mac;
        }
        self
    }

    /// Formats a compact human-readable network banner label (e.g., `"Home5G (wlan0 | gw aa:bb:...)"`).
    pub fn display_summary(&self) -> Option<String>
    {
        let mut parts = Vec::new();
        if let Some(iface) = &self.primary_iface
        {
            parts.push(iface.clone());
        }
        if let Some(mac) = self.primary_gateway_mac
        {
            parts.push(format!("gw {}", format_mac_address(mac)));
        }
        match (&self.primary_ssid, parts.is_empty())
        {
            (Some(ssid), true) => Some(format!("SSID {ssid}")),
            (Some(ssid), false) => Some(format!("SSID {ssid} ({})", parts.join(" | "))),
            (None, false) => Some(parts.join(" | ")),
            (None, true) => None,
        }
    }

    /// Finds an interface entry matching `hint` (`"wlan0"` or WinDivert `"12.0"` `"IfIdx.SubIfIdx"`).
    pub fn find_interface(&self, hint: &str) -> Option<&InterfaceNetworkInfo>
    {
        let trimmed = hint.trim();
        if trimmed.is_empty()
        {
            return None;
        }
        if let Some(exact) = self
            .interfaces
            .iter()
            .find(|i| {
                if cfg!(windows)
                {
                    i.ifname
                        .eq_ignore_ascii_case(trimmed)
                }
                else
                {
                    i.ifname == trimmed
                }
            })
        {
            return Some(exact);
        }
        let parsed_idx = trimmed
            .split_once('.')
            .map_or(trimmed, |(idx, _)| idx)
            .parse::<u32>()
            .ok()
            .filter(|&v| v > 0)?;
        self.interfaces
            .iter()
            .find(|i| i.ifindex == parsed_idx)
    }

    /// Evaluates a packet closure against borrowed `NetworkMatchInput` without cloning.
    pub fn with_match_input<R>(
        &self,
        ifin: Option<&str>,
        ifout: Option<&str>,
        f: impl FnOnce(NetworkMatchInput<'_>) -> R,
    ) -> R
    {
        let hint = ifout
            .filter(|s| {
                !s.trim()
                    .is_empty()
            })
            .or_else(|| {
                ifin.filter(|s| {
                    !s.trim()
                        .is_empty()
                })
            });
        let input = if let Some(iface_hint) = hint
        {
            if let Some(found) = self.find_interface(iface_hint)
            {
                NetworkMatchInput {
                    iface: Some(&found.ifname),
                    ssid: found
                        .ssid
                        .as_deref(),
                    gateway_mac: found.gateway_mac,
                }
            }
            else
            {
                // Explicit non-matching interface (e.g. virtual/tun) must not borrow Wi-Fi SSID.
                NetworkMatchInput { iface: Some(iface_hint), ssid: None, gateway_mac: None }
            }
        }
        else
        {
            NetworkMatchInput {
                iface: self
                    .primary_iface
                    .as_deref(),
                ssid: self
                    .primary_ssid
                    .as_deref(),
                gateway_mac: self.primary_gateway_mac,
            }
        };
        f(input)
    }
}

/// Rate-limited 1 Hz network identity cache tracking monotonic roaming `epoch` bumps.
#[derive(Debug)]
pub struct NetworkIdentityCache
{
    /// Last monotonic boottime second at which OS network discovery ran (`i64::MIN` initially).
    last_refresh_sec: i64,
    /// Monotonic generation incremented whenever the active [`NetworkSnapshot`] changes.
    epoch: u64,
    /// Most recent discovered network snapshot.
    snapshot: NetworkSnapshot,
    /// Disables live OS probing when synthetic snapshots are injected by unit/integration tests.
    frozen_for_test: bool,
}

impl Default for NetworkIdentityCache
{
    /// Creates an empty [`NetworkIdentityCache`] starting at epoch `1` so `0` always invalidates.
    fn default() -> Self
    {
        Self {
            last_refresh_sec: i64::MIN,
            epoch: 1,
            snapshot: NetworkSnapshot::default(),
            frozen_for_test: false,
        }
    }
}

impl NetworkIdentityCache
{
    /// Returns the current monotonic roaming epoch (`>= 1`).
    pub fn epoch(&self) -> u64
    {
        self.epoch
    }

    /// Borrows the last discovered [`NetworkSnapshot`].
    pub fn snapshot(&self) -> &NetworkSnapshot
    {
        &self.snapshot
    }

    /// Replaces the cached snapshot immediately and bumps `epoch` when it differs from the previous value.
    pub fn set_snapshot(&mut self, snapshot: NetworkSnapshot) -> bool
    {
        if self.snapshot == snapshot
        {
            return false;
        }
        self.snapshot = snapshot;
        self.epoch = self
            .epoch
            .saturating_add(1);
        true
    }

    /// Locks a synthetic snapshot for deterministic roaming tests, disabling OS polling on packet ticks.
    pub fn set_frozen_snapshot(&mut self, snapshot: NetworkSnapshot) -> bool
    {
        self.frozen_for_test = true;
        self.set_snapshot(snapshot)
    }

    /// Runs `probe` at most once per `now_sec` second, returning `true` if `snapshot` changed.
    pub fn refresh_with(&mut self, now_sec: i64, probe: impl FnOnce() -> NetworkSnapshot) -> bool
    {
        if self.frozen_for_test || self.last_refresh_sec == now_sec
        {
            return false;
        }
        self.last_refresh_sec = now_sec;
        self.set_snapshot(probe())
    }

    /// Refreshes OS SSID, interface, and gateway MAC info at most once per second, returning `true` on change.
    pub fn refresh_if_stale(&mut self, now_sec: i64) -> bool
    {
        self.refresh_with(now_sec, probe_active_network)
    }
}

/// Queries current OS Wi-Fi SSIDs, active interfaces, and default-gateway MAC addresses immediately.
pub fn probe_active_network() -> NetworkSnapshot
{
    #[cfg(target_os = "linux")]
    {
        crate::rawsend::wlan_linux::probe_linux_network()
    }
    #[cfg(windows)]
    {
        crate::rawsend::wlan_windows::probe_windows_network()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        NetworkSnapshot::default()
    }
}
