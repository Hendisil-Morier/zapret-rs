//! Validated application runtime configuration and profile filter matching.

/// Ordered map storing normalized Lua desync action arguments and named binary blobs.
use std::collections::BTreeMap;
/// Owned paths for startup Lua scripts, PID files, and working directories.
use std::path::PathBuf;

/// Built-in `zapret2` default blobs used to seed `AppConfig::blobs`.
use crate::config::blobs::default_blobs;
/// Typed configuration validation errors.
use crate::config::error::ConfigError;
/// Port, ICMP, IP protocol, and firewall mark filter evaluators.
use crate::config::filter::{
    IcmpFilter, IppFilter, MarkFilter, PortFilter, icmp_filters_match, ipp_filters_match, port_filters_match,
};
/// Per-profile and global SSID, interface, and gateway MAC network filters.
use crate::config::net_filter::{
    GatewayFilter, NameFilter, NetworkMatchInput, format_mac_address, sanitize_section_component,
};
/// Packet position range filters evaluated per action.
use crate::config::range::PacketRange;
/// Milestone 3 conntrack, ipcache, and per-profile list configuration types.
use crate::config::runtime_cfg::{ConntrackConfig, IpCacheConfig, ProfileListsConfig};
/// Default queue number, fwmark, and IP protocol constants.
use crate::packet::constants::{
    DEFAULT_DESYNC_FWMARK, DEFAULT_QUEUE_NUM, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP,
};
/// L7 protocol enums, bitmask matchers, and default none-disable bitmask constant.
use crate::protocol::{L7_PAYLOAD_NONE_MASK, L7Proto, l7_proto_matches};

/// Default forced Lua garbage collection interval in seconds (`LUA_GC_INTERVAL` in `params.h`).
pub const DEFAULT_LUA_GC_INTERVAL: u64 = 60;
/// Default daemon PASS packet sampling divisor (`1` forwarded per `20` PASS packets).
pub const DEFAULT_PASS_SAMPLE_RATE: u64 = 20;

/// Resolved startup Lua script source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LuaInitEntry
{
    /// Path to a Lua script executed via `LuaRuntime::exec_file`.
    File(PathBuf),
    /// Inline Lua code executed via `LuaRuntime::exec_str`.
    Inline(String),
}

/// Optional writable directory configuration exported to Lua via the `WRITABLE` env var (`--writable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WritableDirConfig
{
    /// Use the default directory (`$TMPDIR/zapret-rs`, falling back to `/tmp/zapret-rs`).
    Default,
    /// Use an explicit filesystem directory path.
    Custom(PathBuf),
}

/// Unix control socket binding policy for `nfqws2` (`--control-socket` / `control_socket`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ControlSocketConfig
{
    /// Bind the default path when packet interception is active, and skip it in `--intercept=0`.
    #[default]
    Auto,
    /// Always bind the default control socket path (`$XDG_RUNTIME_DIR/zapret-rs/control.sock` or `/run/zapret-rs/control.sock`).
    Default,
    /// Bind the explicitly specified Unix socket filesystem path.
    Custom(PathBuf),
    /// Disable the control socket server completely (`--control-socket=off`).
    Disabled,
}

/// Validated Lua desync invocation attached to a [`DesyncProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesyncAction
{
    /// Lua global function name invoked for matching packets.
    pub func: String,
    /// Bitmask of allowed [`crate::config::L7Payload`] variants (`0` = all).
    pub payload_mask: u64,
    /// Incoming packet position range filter.
    pub in_range: PacketRange,
    /// Outgoing packet position range filter.
    pub out_range: PacketRange,
    /// String-normalized key-value parameters passed in `desync.arg`.
    pub args: BTreeMap<String, String>,
}

/// Packet L3/L4/L7 attributes evaluated against a [`DesyncProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileMatchInput
{
    /// `true` for IPv6 packets, `false` for IPv4 packets.
    pub is_v6: bool,
    /// Wire transport/next-header protocol number (`IPPROTO_TCP`, `IPPROTO_UDP`, etc.).
    pub l4proto: u8,
    /// Relevant TCP/UDP port number (`0` for non-TCP/UDP protocols).
    pub port: u16,
    /// ICMPv4 or ICMPv6 message type (`0` when not ICMP).
    pub icmp_type: u8,
    /// ICMPv4 or ICMPv6 message code (`0` when not ICMP).
    pub icmp_code: u8,
    /// Kernel firewall mark (`nfmark`) associated with the packet.
    pub fwmark: u32,
    /// Discovered L7 protocol ([`L7Proto::Unknown`] prior to Milestone 3 DPI probes).
    pub l7proto: L7Proto,
}

/// Validated multi-strategy profile with normalized L3/L4/L7 filters and desync actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesyncProfile
{
    /// 1-based active profile index (`dp.n` in `zapret2`).
    pub index: u32,
    /// Optional human-readable profile name.
    pub name: Option<String>,
    /// Optional profile-bound cookie string passed to Lua (`desync.cookie`).
    pub cookie: Option<String>,
    /// Whether IPv4 packets match this profile.
    pub filter_ipv4: bool,
    /// Whether IPv6 packets match this profile.
    pub filter_ipv6: bool,
    /// TCP port filter rules (populated with `deny_all` if another L4 filter is active).
    pub filter_tcp: Vec<PortFilter>,
    /// UDP port filter rules (populated with `deny_all` if another L4 filter is active).
    pub filter_udp: Vec<PortFilter>,
    /// ICMP type/code rules (populated with `skip` if another L4 filter is active).
    pub filter_icmp: Vec<IcmpFilter>,
    /// Non-TCP/UDP/ICMP IP protocol rules (populated with `skip` if another L4 filter is active).
    pub filter_ipp: Vec<IppFilter>,
    /// Allowed L7 protocol bitmask (`0` = all).
    pub filter_l7: u64,
    /// Kernel firewall mark matcher (`mark/mask`).
    pub filter_mark: MarkFilter,
    /// Wi-Fi SSID matcher restricting this profile to matching wireless networks.
    pub filter_ssid: NameFilter,
    /// Network interface name matcher restricting this profile to matching interfaces.
    pub filter_iface: NameFilter,
    /// Upstream default-gateway MAC matcher restricting this profile to matching gateways.
    pub filter_gateway: GatewayFilter,
    /// Per-profile include/exclude hostlists, autohostlist, and CIDR ipset configuration.
    pub lists: ProfileListsConfig,
    /// Ordered Lua desync action pipeline for matching packets.
    pub actions: Vec<DesyncAction>,
}

impl DesyncProfile
{
    /// Returns `true` when `self` specifies at least one SSID, interface, or gateway filter.
    pub fn has_network_filters(&self) -> bool
    {
        !self
            .filter_ssid
            .is_empty()
            || !self
                .filter_iface
                .is_empty()
            || !self
                .filter_gateway
                .is_empty()
    }

    /// Derives the single-file `autohostlist.txt` section header tag for this profile, or `None` for global.
    pub fn network_section_key(&self) -> Option<String>
    {
        if !self
            .filter_ssid
            .neg
            && let Some(ssid) = self
                .filter_ssid
                .include
                .first()
        {
            let clean = sanitize_section_component(ssid);
            if !clean.is_empty()
            {
                return Some(format!("ssid:{clean}"));
            }
        }
        if !self
            .filter_gateway
            .neg
            && let Some(&mac) = self
                .filter_gateway
                .include
                .first()
        {
            return Some(format!("gw:{}", format_mac_address(mac)));
        }
        if !self
            .filter_iface
            .neg
            && let Some(iface) = self
                .filter_iface
                .include
                .first()
        {
            let clean = sanitize_section_component(iface);
            if !clean.is_empty()
            {
                return Some(format!("iface:{clean}"));
            }
        }
        None
    }

    /// Returns `true` when `net` satisfies `filter_ssid`, `filter_iface`, and `filter_gateway`.
    pub fn matches_network(&self, net: NetworkMatchInput<'_>) -> bool
    {
        self.filter_ssid
            .matches_name(net.ssid, false)
            && self
                .filter_iface
                .matches_name(net.iface, cfg!(windows))
            && self
                .filter_gateway
                .matches_mac(net.gateway_mac)
    }

    /// Returns `true` if `(input, net)` satisfies network, mark, L3, L7, and L4 filters on this profile.
    pub fn matches_with_network(&self, input: &ProfileMatchInput, net: NetworkMatchInput<'_>) -> bool
    {
        self.matches_network(net) && self.matches(input)
    }

    /// Returns `true` if `input` satisfies mark, L3, L7, and L4 filters on this profile.
    pub fn matches(&self, input: &ProfileMatchInput) -> bool
    {
        if !self
            .filter_mark
            .matches(input.fwmark)
        {
            return false;
        }
        if (!input.is_v6 && !self.filter_ipv4) || (input.is_v6 && !self.filter_ipv6)
        {
            return false;
        }
        if !l7_proto_matches(input.l7proto, self.filter_l7)
        {
            return false;
        }
        match input.l4proto
        {
            IPPROTO_TCP => port_filters_match(&self.filter_tcp, input.port),
            IPPROTO_UDP => port_filters_match(&self.filter_udp, input.port),
            IPPROTO_ICMP | IPPROTO_ICMPV6 =>
            {
                icmp_filters_match(&self.filter_icmp, input.icmp_type, input.icmp_code)
            }
            _ => ipp_filters_match(&self.filter_ipp, input.l4proto),
        }
    }
}

/// Complete validated application configuration merged from TOML and CLI overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig
{
    /// Netfilter queue number (`--qnum`).
    pub qnum: u16,
    /// Desync firewall mark applied to injected raw packets (`--fwmark`).
    pub fwmark: u32,
    /// Enable IPv4 `SO_BINDTODEVICE` routing fixup.
    pub bind_fix4: bool,
    /// Enable IPv6 `SO_BINDTODEVICE` routing fixup.
    pub bind_fix6: bool,
    /// Enable server-side direction tracking (`--server`, `b_server`).
    pub server: bool,
    /// Enable verbose debug logging.
    pub debug: bool,
    /// Enable NFQUEUE packet interception (`false` runs timers/init only).
    pub intercept: bool,
    /// Daemonize process after startup initialization.
    pub daemon: bool,
    /// Optional PID file written on startup.
    pub pidfile: Option<PathBuf>,
    /// Optional working directory change on startup.
    pub chdir: Option<PathBuf>,
    /// Optional username to drop privileges to.
    pub user: Option<String>,
    /// Optional explicit numeric `uid[:gid,...]` specification.
    pub uid: Option<String>,
    /// Forced Lua garbage collection interval in seconds (`0` disables periodic GC).
    pub lua_gc: u64,
    /// Global connection tracking disable switch and stage timeouts (`--ctrack-*`).
    pub conntrack: ConntrackConfig,
    /// Global IP-to-hostname and hop-count cache configuration (`--ipcache-*`).
    pub ipcache: IpCacheConfig,
    /// Bitmask of L7 payloads excluded from discovery (`--payload-disable`).
    pub payload_disable: u64,
    /// Bitmask of L7 payloads excluded from client-side reassembly (`--reasm-disable`).
    pub reasm_disable: u64,
    /// Optional autohostlist failure debug log path (`--hostlist-auto-debug`).
    pub hostlist_auto_debug: Option<PathBuf>,
    /// Optional writable directory created at startup and exposed via `WRITABLE` (`--writable`).
    pub writable: Option<WritableDirConfig>,
    /// Unix domain control socket policy (`--control-socket`, `control_socket`).
    pub control_socket: ControlSocketConfig,
    /// Sampling divisor for `PASS` telemetry records (`--control-pass-sample`, `0` disables `PASS`).
    pub control_pass_sample: u64,
    /// Install and auto-remove the temporary `zapret_strat_finder` `nftables` table around `nfqws2` (`--nft`).
    pub auto_nft: bool,
    /// Ordered Lua startup scripts and inline snippets.
    pub lua_init: Vec<LuaInitEntry>,
    /// Global Wi-Fi SSID filter enabling packet processing only on matched networks (`--ssid-filter`).
    pub ssid_filter: NameFilter,
    /// Global network interface filter restricting packet processing to matched interfaces (`--iface-filter`).
    pub iface_filter: NameFilter,
    /// Global default-gateway MAC filter restricting packet processing to matched gateways (`--gateway-filter`).
    pub gateway_filter: GatewayFilter,
    /// Named binary blobs registered into Lua globals (`fake_default_*` plus custom entries).
    pub blobs: BTreeMap<String, Vec<u8>>,
    /// Ordered non-skipped DPI desync profiles.
    pub profiles: Vec<DesyncProfile>,
}

impl Default for AppConfig
{
    /// Returns standard `zapret2`-compatible runtime defaults with built-in default blobs.
    fn default() -> Self
    {
        Self {
            qnum: DEFAULT_QUEUE_NUM,
            fwmark: DEFAULT_DESYNC_FWMARK,
            bind_fix4: false,
            bind_fix6: false,
            server: false,
            debug: false,
            intercept: true,
            daemon: false,
            pidfile: None,
            chdir: None,
            user: None,
            uid: None,
            lua_gc: DEFAULT_LUA_GC_INTERVAL,
            conntrack: ConntrackConfig::default(),
            ipcache: IpCacheConfig::default(),
            payload_disable: L7_PAYLOAD_NONE_MASK,
            reasm_disable: L7_PAYLOAD_NONE_MASK,
            hostlist_auto_debug: None,
            writable: None,
            control_socket: ControlSocketConfig::Auto,
            control_pass_sample: DEFAULT_PASS_SAMPLE_RATE,
            auto_nft: false,
            lua_init: Vec::new(),
            ssid_filter: NameFilter::default(),
            iface_filter: NameFilter::default(),
            gateway_filter: GatewayFilter::default(),
            blobs: default_blobs(),
            profiles: Vec::new(),
        }
    }
}

impl AppConfig
{
    /// Returns `true` when `net` passes the global `ssid_filter`, `iface_filter`, and `gateway_filter`.
    pub fn global_network_matches(&self, net: NetworkMatchInput<'_>) -> bool
    {
        self.ssid_filter
            .matches_name(net.ssid, false)
            && self
                .iface_filter
                .matches_name(net.iface, cfg!(windows))
            && self
                .gateway_filter
                .matches_mac(net.gateway_mac)
    }

    /// Enforces cross-field invariants that apply after merging TOML and CLI overrides.
    pub fn validate(&self) -> Result<(), ConfigError>
    {
        if self
            .user
            .is_some()
            && self
                .uid
                .is_some()
        {
            return Err(ConfigError::Validation(
                "cannot specify both `user` and `uid` for privilege drop".to_owned(),
            ));
        }
        for profile in &self.profiles
        {
            if let Err(msg) = profile
                .lists
                .hostlist_auto_settings
                .validate()
            {
                return Err(ConfigError::Validation(msg.to_owned()));
            }
            if profile
                .lists
                .hostlist_auto
                .is_some()
            {
                if self.server
                {
                    return Err(ConfigError::Validation(
                        "autohostlist is not supported in server mode".to_owned(),
                    ));
                }
                if self
                    .conntrack
                    .disable
                {
                    return Err(ConfigError::Validation(
                        "autohostlist is not supported when conntrack is disabled".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}
