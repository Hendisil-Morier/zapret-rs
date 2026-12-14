//! TOML profile merging and hostlist-domain extraction helpers for preserving existing rules.

/// Case-insensitive duplicate filtering while merging profile domain arrays.
use std::collections::HashSet;
/// Writing scoped profile directives into rendered TOML strings cleanly.
use std::fmt::Write as _;

/// Serialization support so Tab 1's domain scope survives `setcap` `exec()` restarts.
use serde::{Deserialize, Serialize};

/// Parsed configuration model validated before returning merged TOML.
use crate::config::AppConfig;
/// Canonical gateway MAC parser normalizing filter signature keys across formats.
use crate::config::parse_mac_address;
/// Network scoping injection helper wrapped by [`render_nfqws2_toml_with_options`].
use crate::tools::strat::net_scope::{ActiveNetworkTarget, inject_network_scope_toml};
/// Base strategy TOML renderer wrapped by [`render_nfqws2_toml_scoped`].
use crate::tools::strat::toml::{CoveredProfile, TomlRenderOptions, render_nfqws2_toml};

/// Default relative autohostlist file placed beside `nfqws2.toml`.
pub const DEFAULT_AUTOHOSTLIST_FILE: &str = "autohostlist.txt";

/// Controls whether generated profiles affect only scanned domains, all domains, or use autohostlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DomainScope
{
    /// Restrict generated profiles to the scanned domains via `hostlist_domains`.
    #[default]
    ScannedOnly,
    /// Omit `hostlist_domains` so generated profiles apply across all domains on that port/protocol.
    AllDomains,
    /// Omit `hostlist_domains` and use `hostlist_auto` so scanned/blocked domains live in the list file.
    AutoHostlist,
}

impl DomainScope
{
    /// Cycles `ScannedOnly -> AllDomains -> AutoHostlist -> ScannedOnly`.
    pub const fn next(self) -> Self
    {
        match self
        {
            Self::ScannedOnly => Self::AllDomains,
            Self::AllDomains => Self::AutoHostlist,
            Self::AutoHostlist => Self::ScannedOnly,
        }
    }

    /// Returns a compact display label for Tab 1's `Domain Scope` row.
    pub const fn label(self) -> &'static str
    {
        match self
        {
            Self::ScannedOnly => "Scanned Only",
            Self::AllDomains => "All Domains (catch-all)",
            Self::AutoHostlist => "Auto Hostlist",
        }
    }
}

/// Renders `profiles` with [`render_nfqws2_toml`] and rewrites per-profile domain scoping for `scope`.
///
/// In [`DomainScope::AllDomains`] and [`DomainScope::AutoHostlist`], keeps only the first winning
/// strategy per `(ipv, port, is_udp, l7_proto)` slot because dropping `hostlist_domains` makes
/// subsequent profiles in the same protocol slot unreachable.
pub fn render_nfqws2_toml_scoped(
    profiles: &[CoveredProfile],
    opts: &TomlRenderOptions,
    scope: DomainScope,
) -> String
{
    let deduped: Vec<CoveredProfile>;
    let scoped = if scope == DomainScope::ScannedOnly
    {
        profiles
    }
    else
    {
        let mut seen_slots = HashSet::new();
        deduped = profiles
            .iter()
            .filter(|covered| {
                let spec = &covered.strategy;
                seen_slots.insert((
                    spec.ipv,
                    spec.proto
                        .default_port(),
                    spec.proto
                        .is_udp(),
                    spec.proto
                        .l7_proto()
                        .as_str(),
                ))
            })
            .cloned()
            .collect();
        &deduped
    };
    let base = render_nfqws2_toml(scoped, opts);
    if scope == DomainScope::ScannedOnly
    {
        return base;
    }
    let mut out = String::with_capacity(base.len() + 64);
    for line in base.lines()
    {
        if line.starts_with("hostlist_domains = ")
        {
            continue;
        }
        let _ = writeln!(out, "{line}");
        if scope == DomainScope::AutoHostlist && line.starts_with("filter_l7 = ")
        {
            let _ = writeln!(out, "hostlist_auto = \"{DEFAULT_AUTOHOSTLIST_FILE}\"");
        }
    }
    out
}

/// Renders scoped `nfqws2.toml` profiles and attaches optional per-network filters (`filter_ssid`/`iface`/`gateway`).
pub fn render_nfqws2_toml_with_options(
    profiles: &[CoveredProfile],
    opts: &TomlRenderOptions,
    scope: DomainScope,
    net_target: Option<&ActiveNetworkTarget>,
) -> String
{
    let base = render_nfqws2_toml_scoped(profiles, opts, scope);
    match net_target
    {
        Some(target) => inject_network_scope_toml(&base, target),
        None => base,
    }
}

/// Extracts unique, trimmed inline `hostlist_domains` entries across every profile in `cfg`.
pub fn extract_hostlist_domains(cfg: &AppConfig) -> Vec<String>
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for prof in &cfg.profiles
    {
        for raw in &prof
            .lists
            .hostlist_domains
        {
            let trimmed = raw.trim();
            if trimmed.is_empty()
            {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            if seen.insert(key)
            {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

/// Reads an array of strings from `table[key]`, returning empty when absent or non-array.
fn read_str_array(table: &toml::Table, key: &str) -> Vec<String>
{
    table
        .get(key)
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Reads an optional boolean key from `table[key]`, defaulting to `false`.
fn read_bool_flag(table: &toml::Table, key: &str) -> bool
{
    table
        .get(key)
        .and_then(toml::Value::as_bool)
        .unwrap_or(false)
}

/// Normalized network filter identity `(ssid, ssid_neg, iface, iface_neg, gw_macs, gw_neg)`.
type NetworkFilterSignature = (Vec<String>, bool, Vec<String>, bool, Vec<String>, bool);

/// Canonical `(filter_l3, filter_tcp, filter_udp, filter_l7, network_filters)` signature for comparing slots.
type FilterSignature = (Vec<String>, Vec<String>, Vec<String>, Vec<String>, NetworkFilterSignature);

/// Normalizes gateway MAC strings so uppercase/hyphenated variants compare identically in merge slots.
fn normalized_gateway_list(table: &toml::Table) -> Vec<String>
{
    read_str_array(table, "filter_gateway")
        .into_iter()
        .map(|raw| {
            let trimmed = raw.trim();
            if let Some(rest) = trimmed.strip_prefix('~')
                && let Ok(mac) = parse_mac_address(rest)
            {
                return format!("~{}", crate::config::format_mac_address(mac));
            }
            if let Ok(mac) = parse_mac_address(trimmed)
            {
                return crate::config::format_mac_address(mac);
            }
            trimmed.to_ascii_lowercase()
        })
        .collect()
}

/// Returns `true` when `prof` configures `filter_ssid`, `filter_iface`, or `filter_gateway`.
fn has_network_filters(prof: &toml::Table) -> bool
{
    !read_str_array(prof, "filter_ssid").is_empty()
        || !read_str_array(prof, "filter_iface").is_empty()
        || !read_str_array(prof, "filter_gateway").is_empty()
}

/// Orders profiles so specific network rules evaluate ahead of unscoped global rules.
fn profile_merge_precedence(prof: &toml::Table) -> u8
{
    match (has_network_filters(prof), is_slot_scope(prof))
    {
        (true, false) => 0,
        (true, true) => 1,
        (false, false) => 2,
        (false, true) => 3,
    }
}

/// Builds the canonical [`FilterSignature`] tuple for `prof`.
fn filter_signature(prof: &toml::Table) -> FilterSignature
{
    let net_sig = (
        read_str_array(prof, "filter_ssid"),
        read_bool_flag(prof, "filter_ssid_neg"),
        read_str_array(prof, "filter_iface"),
        read_bool_flag(prof, "filter_iface_neg"),
        normalized_gateway_list(prof),
        read_bool_flag(prof, "filter_gateway_neg"),
    );
    (
        read_str_array(prof, "filter_l3"),
        read_str_array(prof, "filter_tcp"),
        read_str_array(prof, "filter_udp"),
        read_str_array(prof, "filter_l7"),
        net_sig,
    )
}

/// Returns `true` when `prof` uses non-auto external list or ipset filtering (`hostlist`, `ipset`, `ipset_ip`).
fn has_non_auto_lists(prof: &toml::Table) -> bool
{
    prof.get("hostlist")
        .and_then(toml::Value::as_array)
        .is_some_and(|a| !a.is_empty())
        || prof
            .get("ipset")
            .and_then(toml::Value::as_array)
            .is_some_and(|a| !a.is_empty())
        || prof
            .get("ipset_ip")
            .and_then(toml::Value::as_array)
            .is_some_and(|a| !a.is_empty())
}

/// Returns `true` if `prof` references external/auto list or ipset sources besides inline domains.
pub(crate) fn has_other_lists(prof: &toml::Table) -> bool
{
    has_non_auto_lists(prof) || prof.contains_key("hostlist_auto")
}

/// Returns `true` when `prof` covers an entire protocol slot (`AllDomains` catch-all or plain `hostlist_auto`).
fn is_slot_scope(prof: &toml::Table) -> bool
{
    !prof.contains_key("hostlist_domains") && !has_non_auto_lists(prof)
}

/// Replaces any existing slot-wide (`AllDomains` or `hostlist_auto`) profiles in `sig` with `new_prof`.
fn replace_slot_scope_profile(
    merged_profiles: &mut Vec<toml::Table>,
    sig: &FilterSignature,
    new_prof: toml::Table,
)
{
    let mut replaced = false;
    let mut slot = Some(new_prof);
    merged_profiles.retain_mut(|old_prof| {
        if filter_signature(old_prof) == *sig && is_slot_scope(old_prof)
        {
            if !replaced
            {
                if let Some(fresh) = slot.take()
                {
                    *old_prof = fresh;
                }
                replaced = true;
                return true;
            }
            return false;
        }
        true
    });
    if let Some(fresh) = slot
    {
        let fresh_prec = profile_merge_precedence(&fresh);
        let insert_idx = merged_profiles
            .iter()
            .position(|p| profile_merge_precedence(p) > fresh_prec)
            .unwrap_or(merged_profiles.len());
        merged_profiles.insert(insert_idx, fresh);
    }
}

/// Appends unique string items from `extra` into `target` case-insensitively.
fn merge_unique_strings(target: &mut Vec<toml::Value>, extra: &[String])
{
    let mut seen: HashSet<String> = target
        .iter()
        .filter_map(toml::Value::as_str)
        .map(str::to_ascii_lowercase)
        .collect();
    for item in extra
    {
        let key = item.to_ascii_lowercase();
        if seen.insert(key)
        {
            target.push(toml::Value::String(item.clone()));
        }
    }
}

/// Removes `domains` (case-insensitively) from `prof["hostlist_domains"]`.
///
/// Returns `true` when `prof` originally scoped via `hostlist_domains`, has no remaining domains,
/// and has no other list/ipset directives keeping it meaningful.
fn strip_domains(prof: &mut toml::Table, domains: &HashSet<String>) -> bool
{
    let became_empty = {
        let Some(toml::Value::Array(arr)) = prof.get_mut("hostlist_domains")
        else
        {
            return false;
        };
        arr.retain(|v| {
            v.as_str()
                .is_none_or(|s| !domains.contains(&s.to_ascii_lowercase()))
        });
        arr.is_empty()
    };
    if !became_empty
    {
        return false;
    }
    if !has_other_lists(prof)
    {
        return true;
    }
    prof.remove("hostlist_domains");
    false
}

/// Merges generated `[[profiles]]` from `new_toml` into `existing_toml` without wiping prior rules.
///
/// Preserves existing top-level daemon settings (`qnum`, `fwmark`, `control_socket`, `ipcache`),
/// unions any missing `lua_init` entries, updates/deduplicates overlapping domain profiles cleanly,
/// inserts new domain-scoped profiles before catch-all fallbacks, and validates the output with
/// [`AppConfig::from_toml_str`].
pub fn merge_nfqws2_toml(existing_toml: &str, new_toml: &str) -> Result<String, String>
{
    if existing_toml
        .trim()
        .is_empty()
    {
        return Ok(new_toml.to_owned());
    }
    if new_toml
        .trim()
        .is_empty()
    {
        return Ok(existing_toml.to_owned());
    }
    let mut base: toml::Table =
        toml::from_str(existing_toml).map_err(|err| format!("invalid existing TOML: {err}"))?;
    let incoming: toml::Table =
        toml::from_str(new_toml).map_err(|err| format!("invalid scan TOML: {err}"))?;

    // Union any new `lua_init` script paths required by newly scanned strategies.
    let new_lua = read_str_array(&incoming, "lua_init");
    if !new_lua.is_empty()
        && let Some(a) = crate::tools::strat::exclude::ensure_toml_string_array(&mut base, "lua_init")
    {
        merge_unique_strings(a, &new_lua);
    }

    let mut merged_profiles: Vec<toml::Table> = base
        .get("profiles")
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    v.as_table()
                        .cloned()
                })
                .collect()
        })
        .unwrap_or_default();

    let incoming_profiles: Vec<toml::Table> = incoming
        .get("profiles")
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    v.as_table()
                        .cloned()
                })
                .collect()
        })
        .unwrap_or_default();

    for new_prof in incoming_profiles
    {
        let sig = filter_signature(&new_prof);
        if is_slot_scope(&new_prof)
        {
            replace_slot_scope_profile(&mut merged_profiles, &sig, new_prof);
            continue;
        }

        let new_name = new_prof
            .get("name")
            .and_then(toml::Value::as_str);
        let new_actions = new_prof.get("actions");
        let new_domains = read_str_array(&new_prof, "hostlist_domains");
        let new_set: HashSet<String> = new_domains
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();

        // Remove overwritten domains from older conflicting profiles in the same protocol slot.
        if !new_set.is_empty()
        {
            merged_profiles.retain_mut(|old_prof| {
                let same_slot = filter_signature(old_prof) == sig;
                let same_strat = old_prof
                    .get("name")
                    .and_then(toml::Value::as_str)
                    == new_name
                    && old_prof.get("actions") == new_actions;
                if same_slot && !same_strat
                {
                    return !strip_domains(old_prof, &new_set);
                }
                true
            });
        }

        // Reuse an identical domain/list profile in the same slot by extending its `hostlist_domains`.
        if let Some(existing) = merged_profiles
            .iter_mut()
            .find(|p| {
                filter_signature(p) == sig
                    && !is_slot_scope(p)
                    && p.get("name")
                        .and_then(toml::Value::as_str)
                        == new_name
                    && p.get("actions") == new_actions
            })
        {
            if !new_domains.is_empty()
                && let Some(toml::Value::Array(arr)) = existing.get_mut("hostlist_domains")
            {
                merge_unique_strings(arr, &new_domains);
            }
            continue;
        }

        // Insert new profiles ahead of lower-precedence slots (network-scoped before unscoped fallback).
        let new_prec = profile_merge_precedence(&new_prof);
        let insert_idx = merged_profiles
            .iter()
            .position(|p| profile_merge_precedence(p) > new_prec)
            .unwrap_or(merged_profiles.len());
        merged_profiles.insert(insert_idx, new_prof);
    }

    base.insert(
        "profiles".to_owned(),
        toml::Value::Array(
            merged_profiles
                .into_iter()
                .map(toml::Value::Table)
                .collect(),
        ),
    );
    let rendered =
        toml::to_string_pretty(&base).map_err(|err| format!("failed to serialize merged TOML: {err}"))?;
    AppConfig::from_toml_str(&rendered, None)
        .map_err(|err| format!("merged config failed validation: {err}"))?;
    Ok(rendered)
}
