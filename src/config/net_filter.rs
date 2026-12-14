//! Per-profile and global network identity filters (`filter_ssid`, `filter_iface`, `filter_gateway`).

/// Standard formatting for normalized colon-separated IEEE 802 MAC addresses.
use std::fmt::Write as _;

/// Typed configuration parsing error returned on invalid network filter rules.
use crate::config::error::ConfigError;

/// Observed L2/L3 network attributes evaluated against profile and global network filters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkMatchInput<'a>
{
    /// Active kernel interface name (`"wlan0"`, `"eth0"`, `"Wi-Fi"`), if resolved.
    pub iface: Option<&'a str>,
    /// Associated Wi-Fi SSID for wireless interfaces, if connected and resolved.
    pub ssid: Option<&'a str>,
    /// Upstream default-gateway Ethernet MAC address, if resolved.
    pub gateway_mac: Option<[u8; 6]>,
}

/// Generic include/exclude/negated matcher shared across SSID, interface, and gateway MAC filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkFilter<T>
{
    /// Positive match rules (`~`-free items; empty means unrestricted unless `exclude` rejects).
    pub include: Vec<T>,
    /// Explicitly excluded rules (`~`-prefixed items).
    pub exclude: Vec<T>,
    /// When `true`, inverts positive `include` matching (e.g., `--filter-ssid-neg`).
    pub neg: bool,
}

impl<T> Default for NetworkFilter<T>
{
    /// Returns an unrestricted network filter matching all networks and interfaces.
    fn default() -> Self
    {
        Self { include: Vec::new(), exclude: Vec::new(), neg: false }
    }
}

impl<T> NetworkFilter<T>
{
    /// Returns `true` when neither positive nor negative rules are configured.
    pub fn is_empty(&self) -> bool
    {
        self.include
            .is_empty()
            && self
                .exclude
                .is_empty()
    }

    /// Parses comma-separated or array-element rules with optional `~` exclusion prefixes.
    pub fn parse_items(
        items: &[String],
        neg: bool,
        mut normalize: impl FnMut(&str) -> Result<T, ConfigError>,
    ) -> Result<Self, ConfigError>
    {
        let mut include = Vec::new();
        let mut exclude = Vec::new();
        for entry in items
        {
            for token in entry.split(',')
            {
                let trimmed = token.trim();
                if trimmed.is_empty()
                {
                    continue;
                }
                if let Some(neg_raw) = trimmed.strip_prefix('~')
                {
                    let val = neg_raw.trim();
                    if val.is_empty()
                    {
                        return Err(ConfigError::InvalidNetworkFilter(trimmed.to_owned()));
                    }
                    exclude.push(normalize(val)?);
                }
                else
                {
                    include.push(normalize(trimmed)?);
                }
            }
        }
        Ok(Self { include, exclude, neg })
    }

    /// Returns `true` when `candidate` satisfies both `include` (under `neg`) and `exclude` rules.
    pub fn matches_with<C: Copy>(&self, candidate: Option<C>, eq: impl Fn(&T, C) -> bool) -> bool
    {
        if self.is_empty()
        {
            return true;
        }
        if !self
            .include
            .is_empty()
        {
            let in_include = candidate.is_some_and(|val| {
                self.include
                    .iter()
                    .any(|item| eq(item, val))
            });
            if !(in_include ^ self.neg)
            {
                return false;
            }
        }
        if !self
            .exclude
            .is_empty()
        {
            let in_exclude = candidate.is_some_and(|val| {
                self.exclude
                    .iter()
                    .any(|item| eq(item, val))
            });
            if in_exclude
            {
                return false;
            }
        }
        true
    }
}

/// String list matcher used for `filter_ssid` and `filter_iface`.
pub type NameFilter = NetworkFilter<String>;

/// Gateway MAC address matcher used for `filter_gateway`.
pub type GatewayFilter = NetworkFilter<[u8; 6]>;

impl NameFilter
{
    /// Parses SSID or interface tokens, validating non-empty text without ASCII control characters.
    pub fn parse_names(items: &[String], neg: bool, kind: &str) -> Result<Self, ConfigError>
    {
        Self::parse_items(items, neg, |raw| {
            if raw.is_empty()
                || raw
                    .chars()
                    .any(char::is_control)
            {
                return Err(ConfigError::InvalidNetworkFilter(format!("{kind}: '{raw}'")));
            }
            Ok(raw.to_owned())
        })
    }

    /// Evaluates string equality (exact when `case_insensitive == false`, ASCII case-folded otherwise).
    pub fn matches_name(&self, candidate: Option<&str>, case_insensitive: bool) -> bool
    {
        self.matches_with(candidate, |rule, actual| {
            if case_insensitive { rule.eq_ignore_ascii_case(actual) } else { rule == actual }
        })
    }
}

impl GatewayFilter
{
    /// Parses colon- or hyphen-delimited 6-byte gateway MAC rules (`aa:bb:cc:dd:ee:ff`).
    pub fn parse_macs(items: &[String], neg: bool) -> Result<Self, ConfigError>
    {
        Self::parse_items(items, neg, parse_mac_address)
    }

    /// Matches a resolved upstream gateway MAC against configured rules.
    pub fn matches_mac(&self, candidate: Option<[u8; 6]>) -> bool
    {
        self.matches_with(candidate, |rule, actual| *rule == actual)
    }
}

/// Parses a standard IEEE 802 6-octet MAC address (`aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`).
pub fn parse_mac_address(raw: &str) -> Result<[u8; 6], ConfigError>
{
    let trimmed = raw.trim();
    let sep = if trimmed.contains(':')
    {
        ':'
    }
    else if trimmed.contains('-')
    {
        '-'
    }
    else
    {
        return Err(ConfigError::InvalidNetworkFilter(raw.to_owned()));
    };
    let mut bytes = [0u8; 6];
    let mut parts = trimmed.split(sep);
    for slot in &mut bytes
    {
        let Some(hex) = parts.next()
        else
        {
            return Err(ConfigError::InvalidNetworkFilter(raw.to_owned()));
        };
        if hex.len() != 2
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(ConfigError::InvalidNetworkFilter(raw.to_owned()));
        }
        *slot = u8::from_str_radix(hex, 16).map_err(|_| ConfigError::InvalidNetworkFilter(raw.to_owned()))?;
    }
    if parts
        .next()
        .is_some()
    {
        return Err(ConfigError::InvalidNetworkFilter(raw.to_owned()));
    }
    Ok(bytes)
}

/// Formats a 6-octet MAC address in canonical lowercase colon-separated hexadecimal notation.
pub fn format_mac_address(mac: [u8; 6]) -> String
{
    let mut out = String::with_capacity(17);
    for (idx, byte) in mac
        .iter()
        .enumerate()
    {
        if idx > 0
        {
            out.push(':');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Sanitizes an arbitrary SSID or interface string so `[` / `]` / control chars never corrupt section headers.
pub(crate) fn sanitize_section_component(raw: &str) -> String
{
    raw.chars()
        .filter(|ch| !ch.is_control() && !matches!(ch, '[' | ']'))
        .collect::<String>()
        .trim()
        .to_owned()
}
