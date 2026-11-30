//! Embedded OS DNS/DoH preset catalog (`config/dns.toml`) with optional `~/.config/zapret-rs/dns.toml` overlay.

/// Ordered lookup map merging built-in and custom `[presets.<id>]` entries.
use std::collections::BTreeMap;
/// Filesystem reads for optional user `dns.toml` overlay files.
use std::fs;
/// IPv4 and IPv6 literal parsing to reject malformed resolver entries before OS commands run.
use std::net::{Ipv4Addr, Ipv6Addr};
/// Path inspection for user overlay files.
use std::path::Path;
/// One-time lazy initialization cache for parsed built-in DNS presets.
use std::sync::OnceLock;

/// Serde deserialization for `[presets.<id>]` TOML definitions.
use serde::Deserialize;

/// Resolves the platform configuration directory containing `dns.toml`.
use crate::tools::strat::interactive::default_output_config_path;

/// Default built-in DNS/DoH preset catalog compiled into the binary from `config/dns.toml`.
pub const DEFAULT_DNS_TOML: &str = include_str!("../../config/dns.toml");

/// Canonical order for built-in named presets before any custom user entries.
const BUILTIN_ORDER: &[&str] = &["cloudflare", "google", "quad9", "adguard"];

/// Validated DNS / encrypted DNS preset entry loaded from `config/dns.toml` or user override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPresetSpec
{
    /// Canonical lowercase preset identifier (`"cloudflare"`, `"nextdns"`, ...).
    pub id: String,
    /// Human-readable display label shown in `zapret-rs` status output and modals.
    pub label: String,
    /// Optional case-insensitive lookup aliases (for example `"cf"`, `"1.1.1.1"`).
    pub aliases: Vec<String>,
    /// Primary and secondary IPv4 DNS server addresses.
    pub ipv4: [String; 2],
    /// Optional primary and secondary IPv6 DNS server addresses.
    pub ipv6: Option<[String; 2]>,
    /// Optional `https://` DNS-over-HTTPS URI template registered on Windows 11.
    pub doh: Option<String>,
}

impl DnsPresetSpec
{
    /// Returns `(primary, secondary)` IPv4 DNS server slices.
    pub fn ipv4_servers(&self) -> (&str, &str)
    {
        (&self.ipv4[0], &self.ipv4[1])
    }

    /// Returns `(primary, secondary)` IPv6 DNS server slices when configured.
    pub fn ipv6_servers(&self) -> Option<(&str, &str)>
    {
        self.ipv6
            .as_ref()
            .map(|[a, b]| (a.as_str(), b.as_str()))
    }

    /// Returns the DNS-over-HTTPS URI template when configured.
    pub fn doh_template(&self) -> Option<&str>
    {
        self.doh
            .as_deref()
    }
}

/// Raw TOML schema for one `[presets.<id>]` section (partial updates permitted in user overlays).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDnsPreset
{
    /// Optional display label override.
    label: Option<String>,
    /// Optional lookup aliases override.
    aliases: Option<Vec<String>>,
    /// Primary and secondary IPv4 servers (required for brand-new custom presets).
    ipv4: Option<[String; 2]>,
    /// Optional primary and secondary IPv6 servers.
    ipv6: Option<[String; 2]>,
    /// Optional `https://` DoH template URI (empty string clears an inherited DoH template).
    doh: Option<String>,
}

/// Top-level `dns.toml` file schema mapping `[presets.<id>]` entries.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDnsCatalogFile
{
    /// Named resolver preset table keyed by canonical preset ID.
    presets: BTreeMap<String, RawDnsPreset>,
}

/// Validated collection of built-in and optional custom DNS/DoH presets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCatalog
{
    /// Ordered catalog entries (built-ins first, then sorted custom entries).
    entries: Vec<DnsPresetSpec>,
}

/// Validates and trims two IPv4 literal strings.
fn validate_ipv4_pair(id: &str, pair: [String; 2]) -> Result<[String; 2], String>
{
    let a = pair[0]
        .trim()
        .to_owned();
    let b = pair[1]
        .trim()
        .to_owned();
    a.parse::<Ipv4Addr>()
        .map_err(|_| format!("DNS preset '{id}' has invalid primary IPv4 '{a}'"))?;
    b.parse::<Ipv4Addr>()
        .map_err(|_| format!("DNS preset '{id}' has invalid secondary IPv4 '{b}'"))?;
    Ok([a, b])
}

/// Validates and trims two IPv6 literal strings.
fn validate_ipv6_pair(id: &str, pair: [String; 2]) -> Result<[String; 2], String>
{
    let a = pair[0]
        .trim()
        .to_owned();
    let b = pair[1]
        .trim()
        .to_owned();
    a.parse::<Ipv6Addr>()
        .map_err(|_| format!("DNS preset '{id}' has invalid primary IPv6 '{a}'"))?;
    b.parse::<Ipv6Addr>()
        .map_err(|_| format!("DNS preset '{id}' has invalid secondary IPv6 '{b}'"))?;
    Ok([a, b])
}

/// Validates an optional `https://` DoH URI template without whitespace or control characters.
fn validate_doh_uri(id: &str, raw: Option<String>) -> Result<Option<String>, String>
{
    let Some(uri) = raw
    else
    {
        return Ok(None);
    };
    let trimmed = uri.trim();
    if trimmed.is_empty()
    {
        return Ok(None);
    }
    if !trimmed.starts_with("https://")
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("DNS preset '{id}' has invalid https:// DoH template '{trimmed}'"));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Applies one raw section on top of an existing preset or constructs a new custom entry.
fn merge_preset_entry(
    id: &str,
    existing: Option<&DnsPresetSpec>,
    raw: RawDnsPreset,
) -> Result<DnsPresetSpec, String>
{
    let canonical = id
        .trim()
        .to_ascii_lowercase();
    if canonical.is_empty() || matches!(canonical.as_str(), "auto" | "dhcp" | "reset" | "default" | "status")
    {
        return Err(format!("reserved or empty DNS preset id '{id}'"));
    }
    let ipv4 = match raw.ipv4
    {
        Some(pair) => validate_ipv4_pair(&canonical, pair)?,
        None => existing
            .map(|e| {
                e.ipv4
                    .clone()
            })
            .ok_or_else(|| format!("DNS preset '{canonical}' is missing required `ipv4` pair"))?,
    };
    let ipv6 = match raw.ipv6
    {
        Some(pair) => Some(validate_ipv6_pair(&canonical, pair)?),
        None => existing.and_then(|e| {
            e.ipv6
                .clone()
        }),
    };
    let doh = match raw.doh
    {
        Some(tpl) => validate_doh_uri(&canonical, Some(tpl))?,
        None => existing.and_then(|e| {
            e.doh
                .clone()
        }),
    };
    let label = raw
        .label
        .map(|s| {
            s.trim()
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .or_else(|| {
            existing.map(|e| {
                e.label
                    .clone()
            })
        })
        .unwrap_or_else(|| format!("{canonical} ({})", ipv4[0]));
    let aliases = raw
        .aliases
        .unwrap_or_else(|| {
            existing.map_or_else(Vec::new, |e| {
                e.aliases
                    .clone()
            })
        });
    Ok(DnsPresetSpec { id: canonical, label, aliases, ipv4, ipv6, doh })
}

/// Parses `toml_str` starting from `base` entries in canonical built-in-then-sorted order.
fn parse_with_base(base: &[DnsPresetSpec], toml_str: &str) -> Result<DnsCatalog, String>
{
    let raw: RawDnsCatalogFile =
        toml::from_str(toml_str).map_err(|err| format!("invalid dns.toml: {err}"))?;
    let mut map: BTreeMap<String, DnsPresetSpec> = base
        .iter()
        .cloned()
        .map(|e| (e.id.clone(), e))
        .collect();
    for (id, section) in raw.presets
    {
        let key = id
            .trim()
            .to_ascii_lowercase();
        let merged = merge_preset_entry(&key, map.get(&key), section)?;
        map.insert(key, merged);
    }
    let mut entries = Vec::with_capacity(map.len());
    for &builtin in BUILTIN_ORDER
    {
        if let Some(item) = map.remove(builtin)
        {
            entries.push(item);
        }
    }
    entries.extend(map.into_values());
    Ok(DnsCatalog { entries })
}

/// Emergency built-in Cloudflare fallback used only if embedded `config/dns.toml` failed parsing.
fn emergency_fallback_catalog() -> DnsCatalog
{
    DnsCatalog {
        entries: vec![DnsPresetSpec {
            id: "cloudflare".to_owned(),
            label: "Cloudflare (1.1.1.1, DoH)".to_owned(),
            aliases: vec!["cf".to_owned(), "1.1.1.1".to_owned()],
            ipv4: ["1.1.1.1".to_owned(), "1.0.0.1".to_owned()],
            ipv6: Some(["2606:4700:4700::1111".to_owned(), "2606:4700:4700::1001".to_owned()]),
            doh: Some("https://cloudflare-dns.com/dns-query".to_owned()),
        }],
    }
}

impl DnsCatalog
{
    /// Returns the compiled-in default catalog parsed once from `config/dns.toml`.
    pub fn embedded() -> &'static Self
    {
        static EMBEDDED: OnceLock<DnsCatalog> = OnceLock::new();
        EMBEDDED.get_or_init(|| {
            Self::parse_str(DEFAULT_DNS_TOML).unwrap_or_else(|_| emergency_fallback_catalog())
        })
    }

    /// Parses a standalone or complete `dns.toml` string cleanly without user overlays.
    pub fn parse_str(toml_str: &str) -> Result<Self, String>
    {
        parse_with_base(&[], toml_str)
    }

    /// Loads embedded defaults overlaid with an explicit `dns.toml` file when present.
    pub fn load_with_override(path: Option<&Path>) -> (Self, Option<String>)
    {
        let base = Self::embedded();
        let Some(override_path) = path
        else
        {
            return (base.clone(), None);
        };
        let Ok(raw) = fs::read_to_string(override_path)
        else
        {
            return (base.clone(), None);
        };
        match parse_with_base(&base.entries, &raw)
        {
            Ok(merged) => (merged, None),
            Err(err) => (base.clone(), Some(format!("DNS config {} error: {err}", override_path.display()))),
        }
    }

    /// Loads embedded defaults overlaid with `~/.config/zapret-rs/dns.toml` when present.
    pub fn load_default() -> (Self, Option<String>)
    {
        let path = default_output_config_path().with_file_name("dns.toml");
        Self::load_with_override(Some(&path))
    }

    /// Returns the preset matching canonical `id` (exact lowercase match).
    pub fn get(&self, id: &str) -> Option<&DnsPresetSpec>
    {
        self.entries
            .iter()
            .find(|e| e.id == id)
    }

    /// Looks up a preset case-insensitively by canonical `id` or configured `aliases`.
    pub fn find(&self, query: &str) -> Option<&DnsPresetSpec>
    {
        let key = query
            .trim()
            .to_ascii_lowercase();
        self.entries
            .iter()
            .find(|e| {
                e.id == key
                    || e.aliases
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&key))
            })
    }

    /// Returns all resolved presets in display order.
    pub fn entries(&self) -> &[DnsPresetSpec]
    {
        &self.entries
    }
}
