//! Shared domain normalization, `hostlist_exclude` TOML mutation, and hostlist file editors.

/// Ordered deduplication when collecting domains across inline arrays and list files.
use std::collections::BTreeSet;
/// Filesystem reads for `hostlist_exclude` and `hostlist_auto` files.
use std::fs;
/// File paths resolved relative to `nfqws2.toml`.
use std::path::{Path, PathBuf};

/// Validated `nfqws2.toml` configuration model checked after every mutation.
use crate::config::AppConfig;
/// Section-aware single-file `autohostlist.txt` parser and atomic entry mutator.
use crate::lists::{
    SectionedHostlistEntry, mutate_hostlist_section, parse_section_header, read_sectioned_hostlist_entries,
    unique_domains_from_entries,
};
/// Domain normalization and entry helpers shared with interactive/TUI flows.
use crate::tools::strat::interactive::normalize_domain;

/// Normalizes `raw` and rejects malformed labels, IPs, localhost/local targets, glob chars, or `@`.
pub fn parse_clean_domain(raw: &str) -> Option<String>
{
    if raw.contains('@')
        || raw.contains('{')
        || raw.contains('}')
        || raw.contains('[')
        || raw.contains(']')
        || raw
            .chars()
            .any(char::is_control)
    {
        return None;
    }
    let domain = normalize_domain(raw)?;
    if domain
        .parse::<std::net::IpAddr>()
        .is_ok()
        || domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
    {
        return None;
    }
    let valid_chars = domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let valid_labels = domain
        .split('.')
        .all(|lbl| !lbl.is_empty() && lbl.len() <= 63 && !lbl.starts_with('-') && !lbl.ends_with('-'));
    if !valid_chars || !valid_labels || !domain.contains('.') || domain.contains("..")
    {
        return None;
    }
    Some(domain)
}

/// Reads non-empty, non-comment domain entries from a hostlist file, skipping `[section]` headers.
pub fn read_hostlist_lines(path: &Path) -> Vec<String>
{
    let Ok(raw) = fs::read_to_string(path)
    else
    {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| {
            if parse_section_header(line).is_some()
            {
                return None;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') { None } else { Some(trimmed.to_owned()) }
        })
        .collect()
}

/// Normalizes a hostlist entry (`parse_clean_domain` hostnames/URLs plus bare IPv4/IPv6 literals).
fn parse_hostlist_entry(raw: &str) -> Option<String>
{
    parse_clean_domain(raw).or_else(|| {
        let trimmed = raw.trim();
        trimmed
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| ip.to_string())
    })
}

/// Validates and adds or removes `raw_domain` inside `section` of `path`, preserving unrelated sections.
pub fn mutate_sectioned_hostlist_file(
    path: &Path,
    section: Option<&str>,
    raw_domain: &str,
    add: bool,
) -> Result<Vec<SectionedHostlistEntry>, String>
{
    let Some(domain) = parse_hostlist_entry(raw_domain)
    else
    {
        return Err("invalid hostlist entry (expected hostname or IP address)".to_owned());
    };
    mutate_hostlist_section(path, section, &domain, add)
}

/// Appends or removes `raw_domain` in the global section of `path`, preserving any `[section]` headers.
pub fn mutate_hostlist_file(path: &Path, raw_domain: &str, add: bool) -> Result<Vec<String>, String>
{
    let entries = if !add
    {
        let mut all_entries = read_sectioned_hostlist_entries(path);
        let Some(domain) = parse_hostlist_entry(raw_domain)
        else
        {
            return Err("invalid hostlist entry (expected hostname or IP address)".to_owned());
        };
        let matching_sections: Vec<Option<String>> = all_entries
            .iter()
            .filter(|e| {
                e.domain
                    .eq_ignore_ascii_case(&domain)
            })
            .map(|e| {
                e.section
                    .clone()
            })
            .collect();
        for sec in matching_sections
        {
            all_entries = mutate_hostlist_section(path, sec.as_deref(), &domain, false)?;
        }
        all_entries
    }
    else
    {
        mutate_sectioned_hostlist_file(path, None, raw_domain, true)?
    };
    Ok(unique_domains_from_entries(&entries))
}

/// Returns all unique configured `hostlist_auto` file paths referenced by `cfg`.
pub fn configured_autohostlist_paths(cfg: &AppConfig) -> Vec<PathBuf>
{
    let mut paths = Vec::new();
    for prof in &cfg.profiles
    {
        if let Some(path) = &prof
            .lists
            .hostlist_auto
            && !paths.contains(path)
        {
            paths.push(path.clone());
        }
    }
    paths
}

/// Extracts unique excluded (blacklisted) domains across `hostlist_exclude_domains` and `hostlist_exclude` files.
pub fn extract_exclude_domains(cfg: &AppConfig) -> Vec<String>
{
    let mut domains = BTreeSet::new();
    for prof in &cfg.profiles
    {
        for raw in &prof
            .lists
            .hostlist_exclude_domains
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
            {
                domains.insert(trimmed.to_ascii_lowercase());
            }
        }
        for path in &prof
            .lists
            .hostlist_exclude
        {
            for line in read_hostlist_lines(path)
            {
                domains.insert(line.to_ascii_lowercase());
            }
        }
    }
    domains
        .into_iter()
        .collect()
}

/// Ensures `table[key]` exists as a TOML string array and returns mutable access to it.
pub(crate) fn ensure_toml_string_array<'a>(
    table: &'a mut toml::Table,
    key: &str,
) -> Option<&'a mut Vec<toml::Value>>
{
    match table.entry(key)
    {
        toml::map::Entry::Occupied(e) => match e.into_mut()
        {
            toml::Value::Array(a) => Some(a),
            _ => None,
        },
        toml::map::Entry::Vacant(v) => match v.insert(toml::Value::Array(Vec::new()))
        {
            toml::Value::Array(a) => Some(a),
            _ => None,
        },
    }
}

/// Appends `domain` into `table[key]` string array if not already present (case-insensitive).
pub(crate) fn add_unique_toml_domain(table: &mut toml::Table, key: &str, domain: &str) -> bool
{
    let Some(arr) = ensure_toml_string_array(table, key)
    else
    {
        return false;
    };
    if !arr
        .iter()
        .any(|v| {
            v.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(domain))
        })
    {
        arr.push(toml::Value::String(domain.to_owned()));
    }
    true
}

/// Removes `domain` (case-insensitive) from `table[key]`, removing empty arrays if `prune_empty` is `true`.
pub(crate) fn remove_toml_domain(table: &mut toml::Table, key: &str, domain: &str, prune_empty: bool)
-> bool
{
    let Some(toml::Value::Array(arr)) = table.get_mut(key)
    else
    {
        return false;
    };
    let before = arr.len();
    arr.retain(|v| {
        v.as_str()
            .is_none_or(|s| !s.eq_ignore_ascii_case(domain))
    });
    let removed = arr.len() < before;
    if prune_empty && arr.is_empty()
    {
        table.remove(key);
    }
    removed
}

/// Parses `toml_text`, passes mutable `[[profiles]]` items to `edit`, and re-validates via `AppConfig`.
pub(crate) fn mutate_profiles_toml(
    toml_text: &str,
    base_dir: Option<&Path>,
    mut edit: impl FnMut(&mut Vec<toml::Value>) -> Result<(), String>,
) -> Result<String, String>
{
    let mut root: toml::Table =
        toml::from_str(toml_text).map_err(|err| format!("invalid config TOML: {err}"))?;
    let Some(toml::Value::Array(profiles)) = root.get_mut("profiles")
    else
    {
        return Err("no [[profiles]] configured in nfqws2.toml yet".to_owned());
    };
    if profiles.is_empty()
    {
        return Err("no [[profiles]] configured in nfqws2.toml yet".to_owned());
    }
    edit(profiles)?;
    let rendered = toml::to_string_pretty(&root).map_err(|err| format!("failed to serialize TOML: {err}"))?;
    AppConfig::from_toml_str(&rendered, base_dir)
        .map_err(|err| format!("updated config failed validation: {err}"))?;
    Ok(rendered)
}

/// Adds or removes `raw_domain` in `hostlist_exclude_domains` across all `[[profiles]]` tables.
///
/// Validates the resulting TOML with [`AppConfig::from_toml_str`] before returning so malformed
/// configurations can never be saved or pushed to a running daemon.
pub fn mutate_exclude_domains_toml(
    toml_text: &str,
    raw_domain: &str,
    add: bool,
    base_dir: Option<&Path>,
) -> Result<String, String>
{
    let Some(domain) = parse_hostlist_entry(raw_domain)
    else
    {
        return Err("invalid hostlist entry (expected hostname or IP address)".to_owned());
    };
    mutate_profiles_toml(toml_text, base_dir, |profiles| {
        for item in profiles.iter_mut()
        {
            let Some(prof) = item.as_table_mut()
            else
            {
                continue;
            };
            if add
            {
                let _ = add_unique_toml_domain(prof, "hostlist_exclude_domains", &domain);
            }
            else
            {
                let _ = remove_toml_domain(prof, "hostlist_exclude_domains", &domain, true);
            }
        }
        Ok(())
    })
}
