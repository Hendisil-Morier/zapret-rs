//! OS-level DNS and encrypted DNS (DoH on Windows, DoT on Linux) preset management and CLI.

/// CLI argument and generic program-name slices for `zapret-rs dns` and subprocess capture.
use std::ffi::{OsStr, OsString};
/// Filesystem reads for `/proc/net/route` and `/etc/resolv.conf` on Linux.
#[cfg(target_os = "linux")]
use std::fs;
/// Subprocess execution for `netsh`/`ipconfig` (Windows) and `resolvectl` (Linux).
use std::process::{Command, ExitCode, Stdio};

/// Compiled-in and optional user-overlaid DNS/DoH preset catalog helpers.
use crate::tools::dns_catalog::{DnsCatalog, DnsPresetSpec};

/// Built-in DNS / encrypted DNS presets selectable from CLI or Tab 5 (`Status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsPreset
{
    /// Cloudflare public DNS (`1.1.1.1` / `1.0.0.1`) with DoH/DoT.
    Cloudflare,
    /// Google public DNS (`8.8.8.8` / `8.8.4.4`) with DoH/DoT.
    Google,
    /// Quad9 filtering DNS (`9.9.9.9` / `149.112.112.112`) with DoH/DoT.
    Quad9,
    /// AdGuard public DNS (`94.140.14.14` / `94.140.15.15`) with DoH/DoT.
    AdGuard,
    /// Revert DNS configuration to system/router DHCP defaults.
    Auto,
}

impl DnsPreset
{
    /// Ordered preset list cycled by `[n]` on Tab 5 (`Status`).
    pub const ALL: [Self; 5] = [Self::Cloudflare, Self::Google, Self::Quad9, Self::AdGuard, Self::Auto];

    /// Human-readable preset display name sourced from `config/dns.toml`.
    pub fn label(self) -> &'static str
    {
        if self == Self::Auto
        {
            return "Automatic (DHCP)";
        }
        DnsCatalog::embedded()
            .get(self.cli_name())
            .map_or("Automatic (DHCP)", |spec| {
                spec.label
                    .as_str()
            })
    }

    /// Lowercase CLI token accepted by `zapret-rs dns <preset>`.
    pub const fn cli_name(self) -> &'static str
    {
        match self
        {
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::Quad9 => "quad9",
            Self::AdGuard => "adguard",
            Self::Auto => "auto",
        }
    }

    /// Parses a built-in preset name or alias case-insensitively (`cloudflare`, `google`, `quad9`, `adguard`, `auto`).
    pub fn from_name(raw: &str) -> Option<Self>
    {
        let norm = raw
            .trim()
            .to_ascii_lowercase();
        if matches!(norm.as_str(), "auto" | "dhcp" | "reset" | "default")
        {
            return Some(Self::Auto);
        }
        let found = DnsCatalog::embedded().find(&norm)?;
        match found
            .id
            .as_str()
        {
            "cloudflare" => Some(Self::Cloudflare),
            "google" => Some(Self::Google),
            "quad9" => Some(Self::Quad9),
            "adguard" => Some(Self::AdGuard),
            _ => None,
        }
    }

    /// Returns `(primary, secondary)` IPv4 DNS servers from `config/dns.toml`, or `None` for [`DnsPreset::Auto`].
    pub fn ipv4_servers(self) -> Option<(&'static str, &'static str)>
    {
        if self == Self::Auto
        {
            return None;
        }
        DnsCatalog::embedded()
            .get(self.cli_name())
            .map(DnsPresetSpec::ipv4_servers)
    }

    /// Returns `(primary, secondary)` IPv6 DNS servers from `config/dns.toml`, or `None` for [`DnsPreset::Auto`].
    pub fn ipv6_servers(self) -> Option<(&'static str, &'static str)>
    {
        if self == Self::Auto
        {
            return None;
        }
        DnsCatalog::embedded()
            .get(self.cli_name())
            .and_then(DnsPresetSpec::ipv6_servers)
    }

    /// Returns the DNS-over-HTTPS URI template from `config/dns.toml`, or `None` for [`DnsPreset::Auto`].
    pub fn doh_template(self) -> Option<&'static str>
    {
        if self == Self::Auto
        {
            return None;
        }
        DnsCatalog::embedded()
            .get(self.cli_name())
            .and_then(DnsPresetSpec::doh_template)
    }

    /// Advances to the next preset cyclically.
    pub const fn next(self) -> Self
    {
        match self
        {
            Self::Cloudflare => Self::Google,
            Self::Google => Self::Quad9,
            Self::Quad9 => Self::AdGuard,
            Self::AdGuard => Self::Auto,
            Self::Auto => Self::Cloudflare,
        }
    }

    /// Formats a short preview of the OS change shown in the confirmation modal.
    pub fn command_preview(self) -> String
    {
        match (self.ipv4_servers(), self.doh_template())
        {
            (Some((p, s)), Some(tpl)) => format!("set DNS to {p}, {s} ({tpl})"),
            _ => "revert DNS servers to Automatic (DHCP)".to_owned(),
        }
    }
}

/// Snapshot of the currently active OS DNS resolver configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsStatus
{
    /// Active network interface name (or `"system"` when read from `/etc/resolv.conf`).
    pub interface: String,
    /// Configured DNS server IP addresses.
    pub servers: Vec<String>,
    /// Optional encryption note (`"DoT: opportunistic"`, `"DoH"`, etc.).
    pub encryption: Option<String>,
}

/// Parses the lowest-metric active default-route interface name from Linux `/proc/net/route`.
pub fn parse_linux_default_iface(route_table: &str) -> Option<String>
{
    #[cfg(target_os = "linux")]
    {
        crate::rawsend::wlan_linux::parse_proc_net_route(route_table)
            .into_iter()
            .next()
            .map(|(iface, _, _)| iface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut best: Option<(u32, String)> = None;
        for line in route_table
            .lines()
            .skip(1)
        {
            let cols: Vec<&str> = line
                .split_whitespace()
                .collect();
            if cols.len() < 8 || cols[1] != "00000000" || cols[7] != "00000000"
            {
                continue;
            }
            let Ok(flags) = u32::from_str_radix(cols[3], 16)
            else
            {
                continue;
            };
            if (flags & 0x1) == 0
            {
                continue;
            }
            let metric = cols[6]
                .parse::<u32>()
                .unwrap_or(u32::MAX);
            if best
                .as_ref()
                .is_none_or(|(m, _)| metric < *m)
            {
                best = Some((metric, cols[0].to_owned()));
            }
        }
        best.map(|(_, iface)| iface)
    }
}

/// Parses `nameserver <ip>` entries from `/etc/resolv.conf` text.
pub fn parse_resolv_conf_servers(content: &str) -> Vec<String>
{
    content
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("nameserver")?;
            let ip = rest
                .split_whitespace()
                .next()?;
            Some(ip.to_owned())
        })
        .collect()
}

/// Parses `Connected` interface names from `netsh interface show interface` stdout on Windows.
pub fn parse_windows_connected_interfaces(stdout: &str) -> Vec<String>
{
    let mut out = Vec::new();
    for line in stdout.lines()
    {
        let trimmed = line.trim();
        let mut cols = trimmed.split_whitespace();
        let Some(_admin) = cols.next()
        else
        {
            continue;
        };
        let Some(state) = cols.next()
        else
        {
            continue;
        };
        let Some(_kind) = cols.next()
        else
        {
            continue;
        };
        if !state.eq_ignore_ascii_case("Connected")
        {
            continue;
        }
        if let Some(pos) = trimmed.find(_kind)
        {
            let rest = trimmed[pos + _kind.len()..].trim();
            if !rest.is_empty()
            {
                out.push(rest.to_owned());
            }
        }
    }
    out
}

/// Spawns `program` with `args`, null stdin, and captured stdout/stderr pipes.
pub(crate) fn capture_command_output(program: &OsStr, args: &[&str]) -> Result<std::process::Output, String>
{
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("failed to run {}: {err}", program.to_string_lossy()))
}

/// Runs `program` with `args` silently and returns stdout on exit code 0 or stderr/status on failure.
fn run_cmd_capture(program: &str, args: &[&str]) -> Result<String, String>
{
    let out = capture_command_output(OsStr::new(program), args)?;
    if out
        .status
        .success()
    {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&out.stderr)
        .trim()
        .to_owned();
    let stdout = String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_owned();
    let msg = if !stderr.is_empty() { stderr } else { stdout };
    Err(format!("{program} failed ({}): {msg}", out.status))
}

/// Detects the active interface and configured DNS servers for the current OS.
pub fn detect_dns_status() -> DnsStatus
{
    #[cfg(target_os = "linux")]
    {
        detect_linux_dns_status()
    }
    #[cfg(windows)]
    {
        detect_windows_dns_status()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        DnsStatus { interface: "unknown".to_owned(), servers: Vec::new(), encryption: None }
    }
}

/// Linux DNS detection via `/proc/net/route`, `resolvectl`, and `/etc/resolv.conf` fallback.
#[cfg(target_os = "linux")]
fn detect_linux_dns_status() -> DnsStatus
{
    let iface = fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|s| parse_linux_default_iface(&s))
        .unwrap_or_else(|| "system".to_owned());
    if iface != "system"
        && let Ok(text) = run_cmd_capture("resolvectl", &["dns", &iface])
    {
        let servers: Vec<String> = text
            .split(':')
            .nth(1)
            .map(|rhs| {
                rhs.split_whitespace()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let dot = run_cmd_capture("resolvectl", &["dnsovertls", &iface])
            .ok()
            .and_then(|s| {
                s.split(':')
                    .nth(1)
                    .map(|v| format!("DoT: {}", v.trim()))
            });
        if !servers.is_empty()
        {
            return DnsStatus { interface: iface, servers, encryption: dot };
        }
    }
    let servers = fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf_servers(&s))
        .unwrap_or_default();
    DnsStatus { interface: iface, servers, encryption: None }
}

/// Extracts the DNS server IP from a Windows `netsh dns show encryption` block header.
fn parse_windows_doh_header(trimmed: &str) -> Option<&str>
{
    let rest = trimmed.strip_prefix("Encryption settings for ")?;
    let rest = rest
        .trim_start()
        .strip_prefix("server ")
        .unwrap_or(rest)
        .trim();
    (!rest.is_empty()).then_some(rest)
}

/// Parses `netsh dns show encryption` output to check whether any active DNS server uses DoH with auto-upgrade.
pub fn parse_windows_doh_servers(stdout: &str, servers: &[String]) -> Option<String>
{
    let mut matching = false;
    let mut has_template = false;
    let mut auto_upgrade = false;
    for line in stdout.lines()
    {
        let trimmed = line.trim();
        if let Some(ip) = parse_windows_doh_header(trimmed)
        {
            if matching && has_template && auto_upgrade
            {
                return Some("DoH".to_owned());
            }
            matching = servers
                .iter()
                .any(|s| s == ip);
            has_template = false;
            auto_upgrade = false;
            continue;
        }
        if !matching
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("https://")
        {
            has_template = true;
        }
        else if lower.starts_with("auto-upgrade") && lower.contains("yes")
        {
            auto_upgrade = true;
        }
    }
    (matching && has_template && auto_upgrade).then(|| "DoH".to_owned())
}

/// Collects parsed IPv4 or IPv6 DNS server addresses for `iface` via `netsh interface <family> show dnsservers`.
#[cfg(windows)]
fn collect_windows_dns_family(family: &str, iface: &str, servers: &mut Vec<String>)
{
    let Ok(out) = run_cmd_capture("netsh", &["interface", family, "show", "dnsservers", iface])
    else
    {
        return;
    };
    for tok in out.split_whitespace()
    {
        if tok
            .parse::<std::net::IpAddr>()
            .is_ok()
            && !servers
                .iter()
                .any(|s| s == tok)
        {
            servers.push(tok.to_owned());
        }
    }
}

/// Windows DNS detection via `netsh interface show interface` and `show dnsservers`.
#[cfg(windows)]
fn detect_windows_dns_status() -> DnsStatus
{
    let ifaces = run_cmd_capture("netsh", &["interface", "show", "interface"])
        .map(|s| parse_windows_connected_interfaces(&s))
        .unwrap_or_default();
    let Some(iface) = ifaces
        .into_iter()
        .next()
    else
    {
        return DnsStatus { interface: "none".to_owned(), servers: Vec::new(), encryption: None };
    };
    let mut servers = Vec::new();
    collect_windows_dns_family("ipv4", &iface, &mut servers);
    collect_windows_dns_family("ipv6", &iface, &mut servers);
    let encryption = run_cmd_capture("netsh", &["dns", "show", "encryption"])
        .ok()
        .and_then(|out| parse_windows_doh_servers(&out, &servers));
    DnsStatus { interface: iface, servers, encryption }
}

/// Normalized server/DoH target shared between built-in [`DnsPreset`] and custom [`DnsPresetSpec`].
struct DnsTarget<'a>
{
    /// Human-readable display label reported after applying settings.
    label: &'a str,
    /// Optional IPv4 `(primary, secondary)` server pair (`None` restores DHCP).
    ipv4: Option<(&'a str, &'a str)>,
    /// Optional IPv6 `(primary, secondary)` server pair used on Windows adapters.
    #[cfg_attr(not(windows), allow(dead_code))]
    ipv6: Option<(&'a str, &'a str)>,
    /// Optional `https://` DoH template URI registered on Windows 11.
    #[cfg_attr(not(windows), allow(dead_code))]
    doh: Option<&'a str>,
}

/// Applies `target` to active OS network interfaces.
fn apply_dns_target(target: &DnsTarget<'_>) -> Result<String, String>
{
    #[cfg(windows)]
    {
        apply_windows_dns(target)
    }
    #[cfg(target_os = "linux")]
    {
        apply_linux_dns(target)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = target;
        Err("OS DNS management is only supported on Linux and Windows".to_owned())
    }
}

/// Applies `preset` to the active OS network interface(s).
pub fn apply_dns_preset(preset: DnsPreset) -> Result<String, String>
{
    apply_dns_target(&DnsTarget {
        label: preset.label(),
        ipv4: preset.ipv4_servers(),
        ipv6: preset.ipv6_servers(),
        doh: preset.doh_template(),
    })
}

/// Applies a catalog [`DnsPresetSpec`] entry to the active OS network interface(s).
pub fn apply_dns_spec(spec: &DnsPresetSpec) -> Result<String, String>
{
    apply_dns_target(&DnsTarget {
        label: &spec.label,
        ipv4: Some(spec.ipv4_servers()),
        ipv6: spec.ipv6_servers(),
        doh: spec.doh_template(),
    })
}

/// Builds `netsh dns <action> encryption` arguments enabling DoH auto-upgrade with UDP fallback.
pub fn build_windows_doh_args(action: &str, srv: &str, tpl: &str) -> [String; 7]
{
    [
        "dns".to_owned(),
        action.to_owned(),
        "encryption".to_owned(),
        format!("server={srv}"),
        format!("dohtemplate={tpl}"),
        "autoupgrade=yes".to_owned(),
        "udpfallback=yes".to_owned(),
    ]
}

/// Registers or updates DoH auto-upgrade settings for `srv` in Windows `netsh dns`.
#[cfg(windows)]
fn register_windows_doh(srv: &str, tpl: &str)
{
    for action in ["add", "set"]
    {
        let args = build_windows_doh_args(action, srv, tpl);
        let refs = args
            .each_ref()
            .map(String::as_str);
        if run_cmd_capture("netsh", &refs).is_ok()
        {
            return;
        }
    }
}

/// Configures static primary/secondary or DHCP DNS servers on one Windows `netsh interface <family>`.
#[cfg(windows)]
fn apply_windows_iface_dns(family: &str, name_arg: &str, servers: Option<(&str, &str)>)
-> Result<(), String>
{
    match servers
    {
        Some((primary, secondary)) =>
        {
            run_cmd_capture(
                "netsh",
                &[
                    "interface",
                    family,
                    "set",
                    "dnsservers",
                    name_arg,
                    "static",
                    primary,
                    "primary",
                    "validate=no",
                ],
            )?;
            let _ = run_cmd_capture(
                "netsh",
                &["interface", family, "add", "dnsservers", name_arg, secondary, "index=2", "validate=no"],
            );
        }
        None =>
        {
            run_cmd_capture("netsh", &["interface", family, "set", "dnsservers", name_arg, "source=dhcp"])?;
        }
    }
    Ok(())
}

/// Applies `target` on all `Connected` Windows adapters (IPv4 + IPv6) via `netsh` + `ipconfig /flushdns`.
#[cfg(windows)]
fn apply_windows_dns(target: &DnsTarget<'_>) -> Result<String, String>
{
    let iface_out = run_cmd_capture("netsh", &["interface", "show", "interface"])?;
    let ifaces = parse_windows_connected_interfaces(&iface_out);
    if ifaces.is_empty()
    {
        return Err("no connected Windows network adapter found".to_owned());
    }
    if let Some(tpl) = target.doh
    {
        for (p, s) in [target.ipv4, target.ipv6]
            .into_iter()
            .flatten()
        {
            register_windows_doh(p, tpl);
            register_windows_doh(s, tpl);
        }
    }
    for iface in &ifaces
    {
        let name_arg = format!("name={iface}");
        apply_windows_iface_dns("ipv4", &name_arg, target.ipv4)?;
        let _ = apply_windows_iface_dns("ipv6", &name_arg, target.ipv6);
    }
    let _ = run_cmd_capture("ipconfig", &["/flushdns"]);
    Ok(format!("Applied {} on {}", target.label, ifaces.join(", ")))
}

/// Applies `target` on Linux's default-route interface via `resolvectl` (`systemd-resolved`).
#[cfg(target_os = "linux")]
fn apply_linux_dns(target: &DnsTarget<'_>) -> Result<String, String>
{
    let route = fs::read_to_string("/proc/net/route")
        .map_err(|err| format!("failed to read /proc/net/route: {err}"))?;
    let iface = parse_linux_default_iface(&route)
        .ok_or_else(|| "no active default-route network interface found".to_owned())?;
    match target.ipv4
    {
        Some((primary, secondary)) =>
        {
            run_cmd_capture("resolvectl", &["dns", &iface, primary, secondary])?;
            let _ = run_cmd_capture("resolvectl", &["dnsovertls", &iface, "opportunistic"]);
            let _ = run_cmd_capture("resolvectl", &["flush-caches"]);
            Ok(format!("Applied {} on {iface} (via resolvectl)", target.label))
        }
        None =>
        {
            run_cmd_capture("resolvectl", &["revert", &iface])?;
            let _ = run_cmd_capture("resolvectl", &["flush-caches"]);
            Ok(format!("Reverted DNS on {iface} to Automatic (DHCP)"))
        }
    }
}

/// Prints usage help for `zapret-rs dns`.
fn print_dns_usage()
{
    println!(
        "Usage: zapret-rs dns <status|cloudflare|google|quad9|adguard|auto|custom>\n\n\
         Subcommands:\n  \
           status      Show active network interface and DNS servers\n  \
           cloudflare  Set 1.1.1.1 / 1.0.0.1 with DoH (Windows) or DoT (Linux)\n  \
           google      Set 8.8.8.8 / 8.8.4.4 with DoH (Windows) or DoT (Linux)\n  \
           quad9       Set 9.9.9.9 / 149.112.112.112 with DoH/DoT\n  \
           adguard     Set 94.140.14.14 / 94.140.15.15 with DoH/DoT\n  \
           auto        Revert DNS settings to Automatic (DHCP)\n\n\
         Custom presets can be added in ~/.config/zapret-rs/dns.toml."
    );
}

/// Entry point for `zapret-rs dns ...`.
pub fn run_dns_cli<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let argv: Vec<String> = args
        .into_iter()
        .map(|s| {
            s.into()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let Some(cmd) = argv
        .get(1)
        .map(String::as_str)
    else
    {
        print_dns_usage();
        return ExitCode::SUCCESS;
    };
    if matches!(cmd, "-h" | "--help" | "help")
    {
        print_dns_usage();
        return ExitCode::SUCCESS;
    }
    if cmd.eq_ignore_ascii_case("status")
    {
        let st = detect_dns_status();
        let srvs = if st
            .servers
            .is_empty()
        {
            "none".to_owned()
        }
        else
        {
            st.servers
                .join(", ")
        };
        match st.encryption
        {
            Some(enc) => println!("Interface: {}\nDNS: {} ({enc})", st.interface, srvs),
            None => println!("Interface: {}\nDNS: {}", st.interface, srvs),
        }
        return ExitCode::SUCCESS;
    }
    let result = if DnsPreset::from_name(cmd) == Some(DnsPreset::Auto)
    {
        apply_dns_preset(DnsPreset::Auto)
    }
    else
    {
        let (catalog, warn) = DnsCatalog::load_default();
        if let Some(msg) = warn
        {
            eprintln!("dns warning: {msg}");
        }
        let Some(spec) = catalog.find(cmd)
        else
        {
            eprintln!("unknown DNS preset '{cmd}' (try: status, cloudflare, google, quad9, adguard, auto)");
            return ExitCode::from(2);
        };
        apply_dns_spec(spec)
    };
    match result
    {
        Ok(msg) =>
        {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(err) =>
        {
            eprintln!("dns error: {err}");
            ExitCode::FAILURE
        }
    }
}
