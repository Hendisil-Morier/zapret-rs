//! Comment-preserving TOML preamble scalar and section splicing helpers.

/// File path formatting for root `control_socket` / `nfqws2_config` / `lua_dir` scalars.
use std::path::Path;

/// Grouped root-level `config.toml` scalar options spliced into the preamble.
use crate::tui::config::app_config::AppRootOptions;

/// Splices `desired` `(key, optional_rendered_value)` pairs into the root TOML preamble, keeping comments.
pub(crate) fn splice_root_scalars(doc: &str, desired: &[(&str, Option<String>)]) -> String
{
    let lines: Vec<&str> = doc
        .lines()
        .collect();
    let first_hdr = first_header_line(&lines).unwrap_or(lines.len());
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + desired.len());
    let mut seen = vec![false; desired.len()];
    let (mut ml_dq, mut ml_sq) = (false, false);
    for &line in &lines[..first_hdr]
    {
        let mut handled = false;
        if !ml_dq && !ml_sq
        {
            for (idx, (key, val)) in desired
                .iter()
                .enumerate()
            {
                if matches_root_assignment(line, key)
                {
                    seen[idx] = true;
                    handled = true;
                    if let Some(rendered_val) = val
                    {
                        out_lines.push(format!("{key} = {rendered_val}"));
                    }
                    break;
                }
            }
        }
        advance_multiline_state(line, &mut ml_dq, &mut ml_sq);
        if !handled
        {
            out_lines.push(line.to_owned());
        }
    }
    for (idx, (key, val)) in desired
        .iter()
        .enumerate()
    {
        if !seen[idx]
            && let Some(rendered_val) = val
        {
            let insert_at = out_lines
                .iter()
                .rposition(|l| {
                    !l.trim()
                        .is_empty()
                })
                .map_or(out_lines.len(), |i| i + 1);
            out_lines.insert(insert_at, format!("{key} = {rendered_val}"));
        }
    }
    append_tail_and_join(out_lines, &lines[first_hdr..], doc.ends_with('\n'))
}

/// Updates one root scalar key in `doc` (`Some(raw)` sets string value, `None` removes the assignment).
pub(crate) fn update_single_root_string_scalar(doc: &str, key: &str, val: Option<&str>) -> String
{
    splice_root_scalars(doc, &[(key, val.map(toml_str))])
}

/// Updates `nfqws2_config`, `lua_dir`, `no_nft`, `control_socket`, and optional `autohostlist_debug` in preamble.
pub(crate) fn update_root_scalars(
    doc: &str,
    root: AppRootOptions<'_>,
    autohostlist_debug: Option<Option<&Path>>,
) -> String
{
    let nfq_trimmed = root
        .nfqws2_config
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let lua_trimmed = root
        .lua_dir
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut desired: Vec<(&str, Option<String>)> = vec![
        ("nfqws2_config", nfq_trimmed.map(toml_str)),
        ("lua_dir", lua_trimmed.map(toml_str)),
        (
            "no_nft",
            root.no_nft
                .then(|| "true".to_owned()),
        ),
        (
            "control_socket",
            root.control_socket
                .map(|p| {
                    toml_str(
                        &p.display()
                            .to_string(),
                    )
                }),
        ),
    ];
    if let Some(dbg) = autohostlist_debug
    {
        desired.push((
            "autohostlist_debug",
            dbg.map(|p| {
                toml_str(
                    &p.display()
                        .to_string(),
                )
            }),
        ));
    }
    splice_root_scalars(doc, &desired)
}

/// Appends untouched trailing section `tail_lines`, joins, and preserves trailing newline semantics.
fn append_tail_and_join(mut out_lines: Vec<String>, tail_lines: &[&str], had_trailing_nl: bool) -> String
{
    for &line in tail_lines
    {
        out_lines.push(line.to_owned());
    }
    let mut joined = out_lines.join("\n");
    if had_trailing_nl || !joined.is_empty()
    {
        joined.push('\n');
    }
    joined
}

/// Strips top-level dotted or inline-table assignments matching `prefixes` in the preamble.
pub(crate) fn strip_root_assignments(doc: &str, prefixes: &[&str]) -> String
{
    if prefixes.is_empty()
    {
        return doc.to_owned();
    }
    let lines: Vec<&str> = doc
        .lines()
        .collect();
    let first_hdr = first_header_line(&lines).unwrap_or(lines.len());
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
    let (mut ml_dq, mut ml_sq) = (false, false);
    let mut brace_depth = 0usize;
    let mut dropping_inline = false;

    for &line in &lines[..first_hdr]
    {
        if !ml_dq && !ml_sq
        {
            if dropping_inline
            {
                brace_depth = update_inline_brace_depth(line, brace_depth);
                if brace_depth == 0
                {
                    dropping_inline = false;
                }
                advance_multiline_state(line, &mut ml_dq, &mut ml_sq);
                continue;
            }
            if prefixes
                .iter()
                .any(|p| matches_root_table_key(line, p))
            {
                let after_eq = line
                    .split_once('=')
                    .map_or("", |(_, rhs)| rhs);
                let depth = update_inline_brace_depth(after_eq, 0);
                if depth > 0
                {
                    brace_depth = depth;
                    dropping_inline = true;
                }
                advance_multiline_state(line, &mut ml_dq, &mut ml_sq);
                continue;
            }
        }
        advance_multiline_state(line, &mut ml_dq, &mut ml_sq);
        out_lines.push(line.to_owned());
    }
    append_tail_and_join(out_lines, &lines[first_hdr..], doc.ends_with('\n'))
}

/// Replaces all `[header]` / `[[header]]` sections matching `pred` with `replacement` in place.
pub(crate) fn replace_sections<F: Fn(&str) -> bool>(doc: &str, pred: F, replacement: Option<&str>) -> String
{
    let lines: Vec<&str> = doc
        .lines()
        .collect();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let (mut ml_dq, mut ml_sq) = (false, false);
    let mut active_start: Option<usize> = None;

    for (idx, &line) in lines
        .iter()
        .enumerate()
    {
        if !ml_dq
            && !ml_sq
            && let Some(hdr) = parse_header_name(line)
        {
            if let Some(start) = active_start.take()
            {
                let end = trim_trailing_header_comments(&lines, start, idx);
                spans.push((start, end));
            }
            if pred(&hdr)
            {
                active_start = Some(idx);
            }
        }
        advance_multiline_state(line, &mut ml_dq, &mut ml_sq);
    }
    if let Some(start) = active_start
    {
        spans.push((start, lines.len()));
    }

    if spans.is_empty()
    {
        let Some(block) = replacement
        else
        {
            return doc.to_owned();
        };
        let mut out = doc
            .trim_end()
            .to_owned();
        if !out.is_empty()
        {
            out.push_str("\n\n");
        }
        out.push_str(block);
        out.push('\n');
        return out;
    }

    let first_start = spans[0].0;
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
    for (idx, &line) in lines
        .iter()
        .enumerate()
    {
        if idx == first_start
            && let Some(block) = replacement
        {
            for b_line in block.lines()
            {
                out_lines.push(b_line.to_owned());
            }
        }
        if spans
            .iter()
            .any(|&(s, e)| idx >= s && idx < e)
        {
            continue;
        }
        out_lines.push(line.to_owned());
    }
    let mut out = out_lines.join("\n");
    while out.contains("\n\n\n")
    {
        out = out.replace("\n\n\n", "\n\n");
    }
    let out = out
        .trim_end()
        .to_owned();
    if out.is_empty() { String::new() } else { format!("{out}\n") }
}

/// Formats a TOML quoted string literal cleanly using `toml::Value::String`.
fn toml_str(val: &str) -> String
{
    toml::Value::String(val.to_owned()).to_string()
}

/// Returns `true` when `line` assigns top-level dotted or inline table key `<prefix>.x =` or `<prefix> =`.
fn matches_root_table_key(line: &str, prefix: &str) -> bool
{
    let trimmed = line.trim_start();
    let Some(rest) = trimmed.strip_prefix(prefix)
    else
    {
        return false;
    };
    let after = rest.trim_start();
    after.starts_with('=') || after.starts_with('.')
}

/// Counts unquoted inline `{` / `}` brace balance delta across a preamble assignment line.
fn update_inline_brace_depth(fragment: &str, mut depth: usize) -> usize
{
    let (mut in_dq, mut in_sq, mut esc) = (false, false, false);
    for ch in fragment.chars()
    {
        if in_dq
        {
            if esc
            {
                esc = false;
            }
            else if ch == '\\'
            {
                esc = true;
            }
            else if ch == '"'
            {
                in_dq = false;
            }
            continue;
        }
        if in_sq
        {
            if ch == '\''
            {
                in_sq = false;
            }
            continue;
        }
        match ch
        {
            '#' => break,
            '"' => in_dq = true,
            '\'' => in_sq = true,
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ =>
            {}
        }
    }
    depth
}

/// Returns `true` when `line` assigns top-level scalar `key = ...` outside comments.
fn matches_root_assignment(line: &str, key: &str) -> bool
{
    let trimmed = line.trim_start();
    let Some(rest) = trimmed.strip_prefix(key)
    else
    {
        return false;
    };
    rest.trim_start()
        .starts_with('=')
}

/// Finds the first top-level `[section]` header line index outside multiline TOML strings.
fn first_header_line(lines: &[&str]) -> Option<usize>
{
    let (mut ml_dq, mut ml_sq) = (false, false);
    for (idx, &line) in lines
        .iter()
        .enumerate()
    {
        if !ml_dq && !ml_sq && parse_header_name(line).is_some()
        {
            return Some(idx);
        }
        advance_multiline_state(line, &mut ml_dq, &mut ml_sq);
    }
    None
}

/// Preserves blank lines and comments attached immediately above the next unrelated section header.
fn trim_trailing_header_comments(lines: &[&str], start: usize, end: usize) -> usize
{
    let mut cur = end;
    while cur > start + 1
    {
        let t = lines[cur - 1].trim();
        if t.is_empty() || t.starts_with('#')
        {
            cur -= 1;
        }
        else
        {
            break;
        }
    }
    cur
}

/// Finds the closing byte index of a `[name]` or `[[name]]` header outside quoted key segments.
fn find_header_close(bytes: &[u8], start: usize, double: bool) -> Option<usize>
{
    let mut i = start;
    let (mut in_dq, mut in_sq) = (false, false);
    while i < bytes.len()
    {
        if in_dq
        {
            match bytes[i]
            {
                b'\\' => i = (i + 2).min(bytes.len()),
                b'"' =>
                {
                    in_dq = false;
                    i += 1;
                }
                _ => i += 1,
            }
            continue;
        }
        if in_sq
        {
            if bytes[i] == b'\''
            {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        match bytes[i]
        {
            b'"' => in_dq = true,
            b'\'' => in_sq = true,
            b']' if !double => return Some(i),
            b']' if bytes[i..].starts_with(b"]]") => return Some(i),
            _ =>
            {}
        }
        i += 1;
    }
    None
}

/// Extracts `[name]` / `[[name]]` header name when `line` starts a valid TOML table header.
fn parse_header_name(line: &str) -> Option<String>
{
    let trimmed = line.trim_start();
    if !trimmed.starts_with('[')
    {
        return None;
    }
    let double = trimmed.starts_with("[[");
    let open_len = if double { 2 } else { 1 };
    let close_idx = find_header_close(trimmed.as_bytes(), open_len, double)?;
    let inner = trimmed[open_len..close_idx].trim();
    let tail = trimmed[close_idx + open_len..].trim_start();
    if inner.is_empty() || (!tail.is_empty() && !tail.starts_with('#'))
    {
        return None;
    }
    Some(inner.to_owned())
}

/// Advances past a single-line basic (`"..."`) or literal (`'...'`) TOML string starting at `idx`.
fn skip_single_line_string(bytes: &[u8], idx: usize, quote: u8) -> usize
{
    let mut i = idx + 1;
    while i < bytes.len()
    {
        if quote == b'"' && bytes[i] == b'\\'
        {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote
        {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

/// Tracks unescaped multiline TOML string delimiters across lines.
fn advance_multiline_state(line: &str, ml_dq: &mut bool, ml_sq: &mut bool)
{
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len()
    {
        if *ml_dq
        {
            if bytes[i] == b'\\'
            {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i..].starts_with(b"\"\"\"")
            {
                *ml_dq = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if *ml_sq
        {
            if bytes[i..].starts_with(b"'''")
            {
                *ml_sq = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        match bytes[i]
        {
            b'#' => break,
            b'"' if bytes[i..].starts_with(b"\"\"\"") =>
            {
                *ml_dq = true;
                i += 3;
            }
            b'\'' if bytes[i..].starts_with(b"'''") =>
            {
                *ml_sq = true;
                i += 3;
            }
            b'"' | b'\'' => i = skip_single_line_string(bytes, i, bytes[i]),
            _ => i += 1,
        }
    }
}
