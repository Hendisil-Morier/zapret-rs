//! JSON and mutation helpers exposing sectioned `autohostlist.txt` entries to the Web UI Domains tab.

/// Ordered map so serialized section maps remain deterministic across requests.
use std::collections::BTreeMap;
/// Hostlist file paths inspected or mutated by `/api/domains`.
use std::path::PathBuf;

/// Sectioned `autohostlist.txt` reader and deduplicating domain helper.
use crate::lists::{SectionedHostlistEntry, read_sectioned_hostlist_entries, unique_domains_from_entries};
/// Symlink-safe global and section-targeted hostlist file editors.
use crate::tools::strat::{mutate_hostlist_file, mutate_sectioned_hostlist_file};

/// Collects deduplicated `(section, domain)` entries across every configured `autohostlist.txt` path.
pub fn collect_sectioned_entries(paths: &[PathBuf]) -> Vec<SectionedHostlistEntry>
{
    let mut out: Vec<SectionedHostlistEntry> = Vec::new();
    for path in paths
    {
        for entry in read_sectioned_hostlist_entries(path)
        {
            let dup = out
                .iter()
                .any(|e| {
                    e.section == entry.section
                        && e.domain
                            .eq_ignore_ascii_case(&entry.domain)
                });
            if !dup
            {
                out.push(entry);
            }
        }
    }
    out
}

/// Builds `(unique_domains, entries_json, sections_map_json)` for `GET /api/domains`.
pub fn build_autohostlist_web_views(paths: &[PathBuf])
-> (Vec<String>, serde_json::Value, serde_json::Value)
{
    let entries = collect_sectioned_entries(paths);
    let domains = unique_domains_from_entries(&entries);
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rows = Vec::with_capacity(entries.len());
    for entry in entries
    {
        let tag = entry
            .section
            .clone()
            .unwrap_or_else(|| "global".to_owned());
        let tags = map
            .entry(
                entry
                    .domain
                    .to_ascii_lowercase(),
            )
            .or_default();
        if !tags.contains(&tag)
        {
            tags.push(tag);
        }
        rows.push(serde_json::json!({
            "domain": entry.domain,
            "section": entry.section,
        }));
    }
    (domains, serde_json::Value::Array(rows), serde_json::json!(map))
}

/// Builds `{ "<lowercase domain>": ["global", "ssid:Home5G", ...] }` across `paths`.
pub fn autohostlist_sections_json(paths: &[PathBuf]) -> serde_json::Value
{
    build_autohostlist_web_views(paths).2
}

/// Adds or removes `domain` inside `section` (when provided) or globally in the primary `autohostlist.txt`.
pub fn mutate_web_auto_domain(
    auto_paths: &[PathBuf],
    domain: &str,
    section: Option<&str>,
    add: bool,
) -> Result<Vec<String>, (u16, String)>
{
    let Some(auto_path) = auto_paths.first()
    else
    {
        return Err((400, "Auto Hostlist is disabled; set Domain Scope to Auto Hostlist first".to_owned()));
    };
    if let Some(raw_sec) = section
    {
        let trimmed = raw_sec.trim();
        let target_sec =
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("global") { None } else { Some(trimmed) };
        let entries =
            mutate_sectioned_hostlist_file(auto_path, target_sec, domain, add).map_err(|err| (400, err))?;
        Ok(unique_domains_from_entries(&entries))
    }
    else
    {
        mutate_hostlist_file(auto_path, domain, add).map_err(|err| (400, err))
    }
}
