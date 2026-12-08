//! Mode detection, per-profile domain indexing, and validated `hostlist_domains` TOML mutations.

/// Ordered deduplication when aggregating targeted domains across multiple profiles.
use std::collections::BTreeMap;
/// Base config directory resolution passed to `AppConfig::from_toml_str`.
use std::path::Path;

/// Validated runtime configuration and per-profile filter types.
use crate::config::{AppConfig, DesyncProfile, port_filters_match};
/// L7 protocol variants and bitmask matchers for summarizing profile slots cleanly.
use crate::protocol::{L7Proto, l7_proto_matches};
/// Shared hostlist/TOML parsing and validation helpers.
use crate::tools::strat::exclude::{
    add_unique_toml_domain, mutate_profiles_toml, parse_clean_domain, remove_toml_domain,
};
/// Helper determining whether a profile relies on external/auto lists beyond inline domains.
use crate::tools::strat::merge::has_other_lists;

/// Active domain-management mode inferred from parsed `nfqws2.toml` profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainManagerMode
{
    /// One or more active profiles configure `hostlist_auto` (disk autohostlist + blacklist).
    AutoHostlist,
    /// Inline `hostlist_domains` scoping is active without `hostlist_auto`.
    ScannedOnly,
    /// Unscoped catch-all profiles (or external-only lists); blacklist-focused view.
    CatchAll,
    /// Empty or unloaded configuration without any `[[profiles]]` entries yet.
    #[default]
    Unconfigured,
}

impl DomainManagerMode
{
    /// Returns a concise human-readable mode label for Tab 6 headers.
    pub const fn label(self) -> &'static str
    {
        match self
        {
            Self::AutoHostlist => "Auto Hostlist",
            Self::ScannedOnly => "Scanned Only",
            Self::CatchAll => "Catch-All",
            Self::Unconfigured => "No Config",
        }
    }

    /// Returns `true` when Tab 6 renders both a target column and a Blacklist column.
    pub const fn is_two_column(self) -> bool
    {
        matches!(self, Self::AutoHostlist | Self::ScannedOnly)
    }
}

/// Summary metadata for one non-skipped `[[profiles]]` target selectable in `Scanned Only` dialogs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileTargetInfo
{
    /// Zero-based active profile index matching `AppConfig::profiles` order.
    pub index: usize,
    /// Profile display name (`name` field or `profile #N` fallback).
    pub label: String,
    /// Short protocol/port summary (for example `"tcp:443 tls"` or `"udp:443 quic"`).
    pub proto_summary: String,
    /// Number of inline `hostlist_domains` currently listed in this profile.
    pub domain_count: usize,
}

impl ProfileTargetInfo
{
    /// Formats a single compact line for checkbox lists inside Tab 6 modals.
    pub fn display_row(&self) -> String
    {
        format!("#{} {} [{}] ({})", self.index + 1, self.label, self.proto_summary, self.domain_count)
    }
}

/// Unique inline `hostlist_domains` entry aggregated alongside the profiles that reference it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetedDomainEntry
{
    /// Normalized trimmed hostname present in one or more `hostlist_domains` arrays.
    pub domain: String,
    /// Sorted active profile indices containing `domain`.
    pub profile_indices: Vec<usize>,
    /// Display labels corresponding to `profile_indices` for UI badges.
    pub profile_labels: Vec<String>,
}

impl TargetedDomainEntry
{
    /// Formats profile tags cleanly (`"p1, p2"`).
    pub fn profile_badge(&self) -> String
    {
        self.profile_labels
            .join(", ")
    }
}

/// Detects the primary Tab 6 mode from parsed [`AppConfig`] profiles.
pub fn detect_domain_manager_mode(cfg: &AppConfig) -> DomainManagerMode
{
    if cfg
        .profiles
        .is_empty()
    {
        return DomainManagerMode::Unconfigured;
    }
    if cfg
        .profiles
        .iter()
        .any(|p| {
            p.lists
                .hostlist_auto
                .is_some()
        })
    {
        return DomainManagerMode::AutoHostlist;
    }
    if cfg
        .profiles
        .iter()
        .any(|p| {
            !p.lists
                .hostlist_domains
                .is_empty()
        })
    {
        return DomainManagerMode::ScannedOnly;
    }
    DomainManagerMode::CatchAll
}

/// Formats the canonical UI label for active profile index `idx` within `prof`.
fn profile_label(idx: usize, prof: &DesyncProfile) -> String
{
    prof.name
        .clone()
        .unwrap_or_else(|| format!("profile #{}", prof.index))
        .trim()
        .to_owned()
        .pipe_non_empty(idx)
}

/// Small private helper avoiding empty trimmed labels on hand-edited configs.
trait PipeNonEmpty
{
    /// Replaces empty strings cleanly with `profile #(idx + 1)`.
    fn pipe_non_empty(self, idx: usize) -> String;
}

impl PipeNonEmpty for String
{
    fn pipe_non_empty(self, idx: usize) -> String
    {
        if self.is_empty() { format!("profile #{}", idx + 1) } else { self }
    }
}

/// Builds a concise transport/L7 badge summarizing what traffic `prof` intercepts.
fn summarize_profile_proto(prof: &DesyncProfile) -> String
{
    let has_tcp_80 = port_filters_match(&prof.filter_tcp, 80);
    let has_tcp_443 = port_filters_match(&prof.filter_tcp, 443);
    let has_udp_443 = port_filters_match(&prof.filter_udp, 443);
    let l4 = match (has_tcp_80 || has_tcp_443, has_udp_443)
    {
        (true, false) => match (has_tcp_80, has_tcp_443)
        {
            (true, false) => "tcp:80",
            (false, true) => "tcp:443",
            _ => "tcp",
        },
        (false, true) => "udp:443",
        (true, true) => "tcp+udp",
        (false, false) => "custom",
    };
    let mut l7_parts = Vec::new();
    if prof.filter_l7 != 0
    {
        for (proto, name) in [(L7Proto::Http, "http"), (L7Proto::Tls, "tls"), (L7Proto::Quic, "quic")]
        {
            if l7_proto_matches(proto, prof.filter_l7)
            {
                l7_parts.push(name);
            }
        }
    }
    if l7_parts.is_empty() { l4.to_owned() } else { format!("{l4} {}", l7_parts.join("+")) }
}

/// Extracts selectable target profile descriptors in active `AppConfig::profiles` order.
pub fn extract_profile_targets(cfg: &AppConfig) -> Vec<ProfileTargetInfo>
{
    cfg.profiles
        .iter()
        .enumerate()
        .map(|(index, prof)| ProfileTargetInfo {
            index,
            label: profile_label(index, prof),
            proto_summary: summarize_profile_proto(prof),
            domain_count: prof
                .lists
                .hostlist_domains
                .len(),
        })
        .collect()
}

/// Extracts unique sorted inline `hostlist_domains` entries paired with owning profile badges.
pub fn extract_targeted_domains(cfg: &AppConfig) -> Vec<TargetedDomainEntry>
{
    let mut by_key: BTreeMap<String, TargetedDomainEntry> = BTreeMap::new();
    for (idx, prof) in cfg
        .profiles
        .iter()
        .enumerate()
    {
        let label = profile_label(idx, prof);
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
            let entry = by_key
                .entry(key)
                .or_insert_with(|| TargetedDomainEntry {
                    domain: trimmed.to_ascii_lowercase(),
                    profile_indices: Vec::new(),
                    profile_labels: Vec::new(),
                });
            if !entry
                .profile_indices
                .contains(&idx)
            {
                entry
                    .profile_indices
                    .push(idx);
                entry
                    .profile_labels
                    .push(label.clone());
            }
        }
    }
    by_key
        .into_values()
        .collect()
}

/// Returns `true` when raw TOML `prof` is marked `skip = true` and omitted by `AppConfig`.
fn is_toml_profile_skipped(prof: &toml::Table) -> bool
{
    prof.get("skip")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false)
}

/// Mutates a single profile's `hostlist_domains` array cleanly, enforcing the Catch-All safety guard.
fn mutate_single_profile_domain(prof: &mut toml::Table, domain: &str, add: bool) -> Result<bool, String>
{
    if add
    {
        let _ = add_unique_toml_domain(prof, "hostlist_domains", domain);
        return Ok(true);
    }
    let Some(toml::Value::Array(arr)) = prof.get("hostlist_domains")
    else
    {
        return Ok(false);
    };
    let other_lists = has_other_lists(prof);
    let matches_any = arr
        .iter()
        .any(|v| {
            v.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(domain))
        });
    let remaining = arr
        .iter()
        .filter(|v| {
            v.as_str()
                .is_none_or(|s| !s.eq_ignore_ascii_case(domain))
        })
        .count();
    if matches_any && remaining == 0 && !other_lists
    {
        let pname = prof
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or("profile");
        return Err(format!(
            "cannot remove last domain from '{pname}'; add another domain first or edit [[profiles]] in Tab 3"
        ));
    }
    Ok(remove_toml_domain(prof, "hostlist_domains", domain, true))
}

/// Adds or removes `raw_domain` inside `hostlist_domains` for targeted non-skipped profiles.
///
/// When `add` is `true`, `profile_indices` must be non-empty and selects exact `[[profiles]]`
/// targets (0-based active profile indices matching `AppConfig::profiles`). When `add` is `false`,
/// passing an empty `profile_indices` slice removes the domain across every profile containing it
/// while guarding against emptying a `Scanned Only` profile into an unintended catch-all.
pub fn mutate_profile_domains_toml(
    toml_text: &str,
    raw_domain: &str,
    profile_indices: &[usize],
    add: bool,
    base_dir: Option<&Path>,
) -> Result<String, String>
{
    let domain = if add
    {
        parse_clean_domain(raw_domain)
            .ok_or_else(|| "invalid domain (expected valid hostname like example.com)".to_owned())?
    }
    else
    {
        let trimmed = raw_domain.trim();
        if trimmed.is_empty()
        {
            return Err("domain cannot be empty".to_owned());
        }
        trimmed.to_ascii_lowercase()
    };
    if add && profile_indices.is_empty()
    {
        return Err("select at least one target [[profiles]] entry".to_owned());
    }

    mutate_profiles_toml(toml_text, base_dir, |profiles| {
        let mut active_idx = 0usize;
        let mut touched_any = false;
        let mut matched_target = false;
        for item in profiles.iter_mut()
        {
            let Some(prof) = item.as_table_mut()
            else
            {
                continue;
            };
            if is_toml_profile_skipped(prof)
            {
                continue;
            }
            let current_idx = active_idx;
            active_idx += 1;
            if profile_indices.is_empty() || profile_indices.contains(&current_idx)
            {
                matched_target = true;
                if mutate_single_profile_domain(prof, &domain, add)?
                {
                    touched_any = true;
                }
            }
        }
        if add && !matched_target
        {
            return Err("selected target [[profiles]] entry no longer exists".to_owned());
        }
        if !add && !touched_any
        {
            return Err(format!("{domain} not found in targeted profile hostlists"));
        }
        Ok(())
    })
}
