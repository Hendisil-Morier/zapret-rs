//! Single-file per-network `autohostlist.txt` section parsing, atomic appends, and surgical mutations.

/// Ordered deduplication and line manipulation when editing sectioned hostlist files.
use std::collections::HashSet;
/// Filesystem reads, directory creation, and symlink-safe atomic file writes.
use std::fs::{self, OpenOptions};
/// Buffered line writes for fast appending when trailing section already matches.
use std::io::{self, Write as _};
/// Unix `O_NOFOLLOW` open flag protecting symlink targets against arbitrary writes.
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
/// Target filesystem path for the shared hostlist/autohostlist file.
use std::path::Path;

/// Streaming plain/gzip reader and list token extractor shared across list loaders.
use crate::lists::file_loader::read_list_lines;
/// Core hostlist pool populated strictly from lines matching a single network section.
use crate::lists::hostlist::HostlistPool;

/// Global section label reserved for lines inside explicit `[global]` / `[default]` blocks.
const GLOBAL_TAG_NAMES: &[&str] = &["global", "default"];

/// Parsed `(section_tag, domain)` row returned for UI/Web Domain Manager display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionedHostlistEntry
{
    /// Section tag owning this entry (`None` for global entries, `Some("ssid:Home5G")` etc. when scoped).
    pub section: Option<String>,
    /// Normalized hostname or IP literal entry stored under that section.
    pub domain: String,
}

/// Parses an INI-style `[section]` header line inside `autohostlist.txt`.
///
/// Returns `None` for normal domain/comment lines, `Some(None)` for `[global]`/`[default]`,
/// and `Some(Some(tag))` for network headers such as `[ssid:Home5G]` or `[gw:aa:bb:cc:dd:ee:ff]`.
pub fn parse_section_header(line: &str) -> Option<Option<String>>
{
    let trimmed = line.trim();
    let inner = trimmed
        .strip_prefix('[')?
        .strip_suffix(']')?
        .trim();
    if inner.is_empty()
    {
        return None;
    }
    if GLOBAL_TAG_NAMES
        .iter()
        .any(|g| inner.eq_ignore_ascii_case(g))
    {
        return Some(None);
    }
    Some(Some(inner.to_owned()))
}

/// Loads `path` into a [`HostlistPool`], retaining `target_section` entries plus inherited global entries.
///
/// When `target_section` is `Some(tag)`, lines inside `[tag]` are inserted ahead of global (`None`) lines
/// so per-network inclusions or `!` exemptions override global entries for the same host.
pub fn read_hostlist_pool_section(path: &Path, target_section: Option<&str>) -> io::Result<HostlistPool>
{
    let mut pool = HostlistPool::new();
    let mut current_section: Option<String> = None;
    let mut deferred_global: Vec<String> = Vec::new();
    read_list_lines(path, |line| {
        if let Some(next_sec) = parse_section_header(line)
        {
            current_section = next_sec;
            return;
        }
        if current_section.as_deref() == target_section
        {
            let _ = pool.add_raw_line(line);
        }
        else if target_section.is_some() && current_section.is_none()
        {
            deferred_global.push(line.to_owned());
        }
    })?;
    for line in &deferred_global
    {
        let _ = pool.add_raw_line(line);
    }
    Ok(pool)
}

/// Extracts all non-comment entries in `path` paired with their active `[section]` tag.
pub fn read_sectioned_hostlist_entries(path: &Path) -> Vec<SectionedHostlistEntry>
{
    let Ok(raw) = fs::read_to_string(path)
    else
    {
        return Vec::new();
    };
    let mut current_section: Option<String> = None;
    let mut out = Vec::new();
    for line in raw.lines()
    {
        if let Some(next_sec) = parse_section_header(line)
        {
            current_section = next_sec;
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with('/')
        {
            continue;
        }
        out.push(SectionedHostlistEntry { section: current_section.clone(), domain: trimmed.to_owned() });
    }
    out
}

/// Writes `content` to `path` with `O_NOFOLLOW` on Unix to block symlink traversal writes, creating parent directories.
pub fn write_file_nofollow(path: &Path, content: &str) -> io::Result<()>
{
    if let Some(parent) = path.parent()
        && !parent
            .as_os_str()
            .is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut file = opts.open(path)?;
    file.write_all(content.as_bytes())
}

/// Returns `true` if `path` currently ends under `target_section` (allowing O(1) append).
fn trailing_section_matches(raw: &str, target_section: Option<&str>) -> bool
{
    let mut current: Option<String> = None;
    for line in raw.lines()
    {
        if let Some(next_sec) = parse_section_header(line)
        {
            current = next_sec;
        }
    }
    current.as_deref() == target_section
}

/// Inserts `entry` into the matching `target_section` of `raw` (or creates a new `[tag]` section cleanly).
fn insert_entry_into_section(raw: &str, target_section: Option<&str>, entry: &str) -> String
{
    let mut lines: Vec<String> = raw
        .lines()
        .map(str::to_owned)
        .collect();
    let mut current: Option<String> = None;
    let mut last_idx_in_target: Option<usize> = None;
    let mut first_section_idx: Option<usize> = None;

    for (idx, line) in lines
        .iter()
        .enumerate()
    {
        if let Some(next_sec) = parse_section_header(line)
        {
            if first_section_idx.is_none()
            {
                first_section_idx = Some(idx);
            }
            current = next_sec;
            if current.as_deref() == target_section
            {
                last_idx_in_target = Some(idx);
            }
            continue;
        }
        if current.as_deref() == target_section
        {
            last_idx_in_target = Some(idx);
        }
    }

    if let Some(insert_after) = last_idx_in_target
    {
        let mut pos = insert_after + 1;
        while pos > 0
            && lines[pos - 1]
                .trim()
                .is_empty()
            && pos < lines.len()
        {
            pos -= 1;
        }
        lines.insert(pos, entry.to_owned());
    }
    else if target_section.is_none()
    {
        let pos = first_section_idx.unwrap_or(0);
        lines.insert(pos, entry.to_owned());
    }
    else if let Some(tag) = target_section
    {
        if !lines.is_empty()
            && !lines
                .last()
                .is_some_and(|l| {
                    l.trim()
                        .is_empty()
                })
        {
            lines.push(String::new());
        }
        lines.push(format!("[{tag}]"));
        lines.push(entry.to_owned());
    }

    let mut rendered = lines.join("\n");
    if !rendered.is_empty()
    {
        rendered.push('\n');
    }
    rendered
}

/// Appends one hostname/token `entry` into `target_section` of a shared hostlist file.
///
/// Uses direct `O_APPEND` writes when the trailing file section already matches `target_section`
/// (preserving O(1) appends on unsectioned files or repeated active-network hits), and splices
/// cleanly when inserting into earlier sections or creating a new `[tag]` header.
pub fn append_to_list_section(path: &Path, target_section: Option<&str>, entry: &str) -> io::Result<()>
{
    let existing = fs::read_to_string(path).unwrap_or_default();
    if existing.is_empty() && target_section.is_none()
    {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        return writeln!(file, "{entry}");
    }
    if trailing_section_matches(&existing, target_section)
    {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        if !existing.is_empty() && !existing.ends_with('\n')
        {
            writeln!(file)?;
        }
        return writeln!(file, "{entry}");
    }
    let updated = insert_entry_into_section(&existing, target_section, entry);
    write_file_nofollow(path, &updated)
}

/// Removes matching `(target_section, domain)` line(s) from `raw` and prunes empty trailing section headers.
fn remove_entry_from_section(raw: &str, target_section: Option<&str>, domain: &str) -> String
{
    let mut kept = Vec::new();
    let mut current: Option<String> = None;
    for line in raw.lines()
    {
        if let Some(next_sec) = parse_section_header(line)
        {
            current = next_sec;
            kept.push(line.to_owned());
            continue;
        }
        if current.as_deref() == target_section
            && line
                .trim()
                .eq_ignore_ascii_case(domain)
        {
            continue;
        }
        kept.push(line.to_owned());
    }

    // Prune any `[section]` header that now has zero domain lines underneath it.
    let mut pruned = Vec::with_capacity(kept.len());
    let mut idx = 0usize;
    while idx < kept.len()
    {
        if parse_section_header(&kept[idx]).is_some()
        {
            let mut look = idx + 1;
            let mut has_domain = false;
            while look < kept.len()
            {
                if parse_section_header(&kept[look]).is_some()
                {
                    break;
                }
                let t = kept[look].trim();
                if !t.is_empty() && !t.starts_with('#')
                {
                    has_domain = true;
                    break;
                }
                look += 1;
            }
            if !has_domain
            {
                idx += 1;
                continue;
            }
        }
        pruned.push(kept[idx].clone());
        idx += 1;
    }

    while pruned
        .first()
        .is_some_and(|l| {
            l.trim()
                .is_empty()
        })
    {
        pruned.remove(0);
    }
    while pruned
        .last()
        .is_some_and(|l| {
            l.trim()
                .is_empty()
        })
    {
        pruned.pop();
    }

    let mut rendered = pruned.join("\n");
    if !rendered.is_empty()
    {
        rendered.push('\n');
    }
    rendered
}

/// Adds or removes `clean_domain` within `target_section` of `path`, preserving unrelated sections and comments.
pub fn mutate_hostlist_section(
    path: &Path,
    target_section: Option<&str>,
    clean_domain: &str,
    add: bool,
) -> Result<Vec<SectionedHostlistEntry>, String>
{
    let existing_entries = read_sectioned_hostlist_entries(path);
    if add
    {
        let already = existing_entries
            .iter()
            .any(|e| {
                e.section
                    .as_deref()
                    == target_section
                    && e.domain
                        .eq_ignore_ascii_case(clean_domain)
            });
        if !already
        {
            append_to_list_section(path, target_section, clean_domain)
                .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
        }
        return Ok(read_sectioned_hostlist_entries(path));
    }

    let raw = fs::read_to_string(path).unwrap_or_default();
    let updated = remove_entry_from_section(&raw, target_section, clean_domain);
    write_file_nofollow(path, &updated)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    Ok(read_sectioned_hostlist_entries(path))
}

/// Deduplicates entries case-insensitively inside each section while returning plain domain list.
pub fn unique_domains_from_entries(entries: &[SectionedHostlistEntry]) -> Vec<String>
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in entries
    {
        if seen.insert(
            entry
                .domain
                .to_ascii_lowercase(),
        )
        {
            out.push(
                entry
                    .domain
                    .clone(),
            );
        }
    }
    out
}
