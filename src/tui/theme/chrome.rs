//! Theme-driven panel builders, `[key]` badge styling, log tagging, and TOML/`nftables` highlighters.

/// `ratatui` layout, color, text modifier, and styling primitives.
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
};

/// Active configurable color palette slots.
use crate::tui::theme::config::Theme;
/// Shared inline cursor formatting helper.
use crate::tui::types::format_inline_cursor_value;

/// Computes a centered [`Rect`] of size `(width, height)` inside `area`.
pub fn centered_rect(area: Rect, width: u16, height: u16) -> Rect
{
    Rect {
        x: area.x
            + area
                .width
                .saturating_sub(width)
                / 2,
        y: area.y
            + area
                .height
                .saturating_sub(height)
                / 2,
        width,
        height,
    }
}

/// Computes a centered [`Rect`] inside `area` with width clamped to `min_w..=max_w` (4px horizontal
/// margin) and height clamped to `min_h..=max_h` (2px vertical margin).
pub fn clamped_centered_rect(area: Rect, max_w: u16, min_w: u16, max_h: u16, min_h: u16) -> Rect
{
    let w = max_w
        .min(
            area.width
                .saturating_sub(4),
        )
        .max(min_w.min(area.width));
    let h = max_h
        .min(
            area.height
                .saturating_sub(2),
        )
        .max(min_h.min(area.height));
    centered_rect(area, w, h)
}

/// Splits a centered detail modal `popup` into `[meta, body, hint]` with explicit `meta_height`.
pub(crate) fn detail_modal_rows(popup: Rect, meta_height: u16) -> [Rect; 3]
{
    let inner = panel_block("", Color::Reset, Color::Reset).inner(popup);
    let max_meta = inner
        .height
        .saturating_sub(5)
        .max(1);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(meta_height.clamp(1, max_meta)),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(inner);
    [rows[0], rows[1], rows[2]]
}

/// Computes the centered outer `popup` rect and 3 inner rows (`meta`, `body`, `hint`) for detail modals.
pub(crate) fn detail_modal_layout(area: Rect) -> (Rect, [Rect; 3])
{
    let popup = clamped_centered_rect(area, 82, 40, 20, 12);
    let rows = detail_modal_rows(popup, 6);
    (popup, rows)
}

/// Renders a centered 3-row detail modal frame (`meta` / `body` / `hint`) with optional `meta_height`.
pub(crate) fn render_detail_modal_shell_sized(
    frame: &mut Frame,
    title: String,
    accent: Color,
    meta_height: u16,
) -> [Rect; 3]
{
    let popup = clamped_centered_rect(frame.area(), 82, 40, 20, 12);
    frame.render_widget(Clear, popup);
    let outer = panel_block(title, accent, accent).border_style(
        Style::default()
            .fg(accent)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_widget(outer, popup);
    detail_modal_rows(popup, meta_height)
}

/// Renders a centered 3-row detail modal frame (`meta` / `body` / `hint`) and returns `([rows], key_style)`.
pub(crate) fn render_detail_modal_shell(
    frame: &mut Frame,
    title: String,
    accent: Color,
    theme: &Theme,
) -> ([Rect; 3], Style)
{
    let rows = render_detail_modal_shell_sized(frame, title, accent, 6);
    let key_st = Style::default()
        .fg(theme.info)
        .add_modifier(Modifier::BOLD);
    (rows, key_st)
}

/// Splits `area` into a 3-row header strip and two horizontal columns (`left_pct` / `right_pct`).
pub(crate) fn split_banner_and_two_columns(area: Rect, left_pct: u16, right_pct: u16) -> (Rect, [Rect; 2])
{
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(8)])
        .split(area);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(left_pct), Constraint::Percentage(right_pct)])
        .split(rows[1]);
    (rows[0], [cols[0], cols[1]])
}

/// Formats an active inline edit banner line (`<label><value-with-cursor>   <hint>`) with shared styles.
pub(crate) fn format_inline_cursor_line<'a>(
    label: &'a str,
    value: &'a str,
    cursor: usize,
    hint: &'a str,
    t: &Theme,
) -> Line<'a>
{
    Line::from(vec![
        Span::styled(
            label,
            Style::default()
                .fg(t.accent_bright)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format_inline_cursor_value(value, cursor),
            Style::default()
                .fg(t.text)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(hint, Style::default().fg(t.muted)),
    ])
}

/// Joins all span contents of `lines` with newlines into a plain string for wrap calculation.
pub(crate) fn lines_plain_text(lines: &[Line<'_>]) -> String
{
    lines
        .iter()
        .map(|l| {
            l.spans
                .iter()
                .map(|s| {
                    s.content
                        .as_ref()
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Renders the shared bottom action hint for scrollable detail modals.
pub(crate) fn render_detail_scroll_footer(frame: &mut Frame, area: Rect, theme: &Theme)
{
    frame.render_widget(
        Paragraph::new(Span::styled(
            "[Esc / d / Enter] Close   [Up / Down] Scroll",
            Style::default()
                .fg(theme.warn_bright)
                .add_modifier(Modifier::BOLD),
        )),
        area,
    );
}

/// Builds a bordered [`Block`] with colored border lines and a bold colored title.
pub fn panel_block(title: impl Into<String>, border: Color, title_color: Color) -> Block<'static>
{
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border))
        .title(Span::styled(
            title.into(),
            Style::default()
                .fg(title_color)
                .add_modifier(Modifier::BOLD),
        ))
}

/// Highlights `[key]` segments in footer and modal hint bars using `theme` colors.
pub fn styled_key_hints<'a>(hints: &'a str, theme: &Theme) -> Vec<Span<'a>>
{
    let mut spans = Vec::new();
    let mut rest = hints;
    while let Some(open) = rest.find('[')
    {
        if open > 0
        {
            spans.push(Span::styled(&rest[..open], Style::default().fg(theme.subtle)));
        }
        let after_open = &rest[open..];
        if let Some(close) = after_open.find(']')
        {
            let keycap = &after_open[..=close];
            spans.push(Span::styled(
                keycap,
                Style::default()
                    .fg(theme.warn_bright)
                    .add_modifier(Modifier::BOLD),
            ));
            rest = &after_open[close + 1..];
        }
        else
        {
            spans.push(Span::styled(after_open, Style::default().fg(theme.subtle)));
            rest = "";
            break;
        }
    }
    if !rest.is_empty()
    {
        spans.push(Span::styled(rest, Style::default().fg(theme.subtle)));
    }
    spans
}

/// Owned variant of [`styled_key_hints`] for dynamically formatted hint bars.
pub fn styled_key_hints_owned(hints: &str, theme: &Theme) -> Vec<Span<'static>>
{
    styled_key_hints(hints, theme)
        .into_iter()
        .map(|s| {
            Span::styled(
                s.content
                    .into_owned(),
                s.style,
            )
        })
        .collect()
}

/// Picks a semantic foreground color from `theme` for the bottom status banner message.
pub fn status_banner_color(banner: &str, theme: &Theme) -> Color
{
    let lower = banner.to_ascii_lowercase();
    if lower.contains("error")
        || lower.contains("fail")
        || lower.contains("lost")
        || lower.contains("invalid")
    {
        theme.err_bright
    }
    else if lower.contains("warn")
        || lower.contains("stopped")
        || lower.contains("pause")
        || lower.contains("missing")
    {
        theme.warn_bright
    }
    else if lower.contains("attach")
        || lower.contains("running")
        || lower.contains("saved")
        || lower.contains("reload")
        || lower.contains("pushed")
        || lower.contains("active")
        || lower.contains("complete")
        || lower.contains("theme:")
    {
        theme.ok_bright
    }
    else
    {
        theme.text
    }
}

/// Formats one log line with a color-coded `[tag]` badge and readable message text.
pub fn log_line_spans<'a>(line: &'a str, theme: &Theme) -> Line<'a>
{
    if line.starts_with('[')
        && let Some(end) = line.find(']')
    {
        let tag = &line[..=end];
        let body = &line[end + 1..];
        let (tag_col, body_col) = if tag.starts_with("[PASS") || tag.starts_with("[attach")
        {
            (theme.ok_bright, theme.ok)
        }
        else if tag.starts_with("[FAIL") || tag.starts_with("[error")
        {
            (theme.err_bright, theme.err)
        }
        else if tag.starts_with("[warn")
        {
            (theme.warn_bright, theme.warn)
        }
        else if tag.starts_with("[reload") || tag.starts_with("[cfg") || tag.starts_with("[stop")
        {
            (theme.special_bright, theme.text)
        }
        else
        {
            (theme.accent_bright, theme.subtle)
        };
        return Line::from(vec![
            Span::styled(
                tag,
                Style::default()
                    .fg(tag_col)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(body, Style::default().fg(body_col)),
        ]);
    }
    Line::from(Span::styled(line, Style::default().fg(theme.text)))
}

/// Syntax-highlights TOML lines for Tab 3's `nfqws2.toml` viewer using `theme`.
pub fn highlight_toml<'a>(text: &'a str, theme: &Theme) -> Vec<Line<'a>>
{
    text.lines()
        .map(|l| highlight_toml_line(l, theme))
        .collect()
}

/// Highlights a single TOML line into colored `ratatui` spans.
fn highlight_toml_line<'a>(line: &'a str, theme: &Theme) -> Line<'a>
{
    let trimmed = line.trim_start();
    if trimmed.is_empty()
    {
        return Line::default();
    }
    if trimmed.starts_with('#')
    {
        return Line::from(Span::styled(line, Style::default().fg(theme.muted)));
    }
    if trimmed.starts_with('[')
    {
        if let Some(close) = line.rfind(']')
        {
            let (head, tail) = line.split_at(close + 1);
            return Line::from(vec![
                Span::styled(
                    head,
                    Style::default()
                        .fg(theme.special_bright)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(tail, Style::default().fg(theme.muted)),
            ]);
        }
        return Line::from(Span::styled(
            line,
            Style::default()
                .fg(theme.special_bright)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if let Some(eq_idx) = line.find('=')
    {
        let key = &line[..eq_idx];
        let rhs = &line[eq_idx + 1..];
        let mut spans = vec![
            Span::styled(key, Style::default().fg(theme.accent_bright)),
            Span::styled("=", Style::default().fg(theme.muted)),
        ];
        spans.extend(highlight_toml_value(rhs, theme));
        return Line::from(spans);
    }
    Line::from(Span::styled(line, Style::default().fg(theme.subtle)))
}

/// Advances `idx` across a contiguous run of ASCII whitespace and returns it as a raw span.
fn scan_whitespace_span<'a>(src: &'a str, idx: &mut usize) -> Span<'a>
{
    let bytes = src.as_bytes();
    let start = *idx;
    while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace()
    {
        *idx += 1;
    }
    Span::raw(&src[start..*idx])
}

/// Highlights TOML value tokens (strings, numbers/booleans, punctuation, trailing comments).
fn highlight_toml_value<'a>(rhs: &'a str, theme: &Theme) -> Vec<Span<'a>>
{
    let mut spans = Vec::new();
    let bytes = rhs.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len()
    {
        let ch = bytes[idx];
        if ch == b'#'
        {
            spans.push(Span::styled(&rhs[idx..], Style::default().fg(theme.muted)));
            break;
        }
        if ch == b'"' || ch == b'\''
        {
            let quote = ch;
            let start = idx;
            idx += 1;
            while idx < bytes.len()
            {
                if bytes[idx] == b'\\' && quote == b'"' && idx + 1 < bytes.len()
                {
                    idx += 2;
                    continue;
                }
                if bytes[idx] == quote
                {
                    idx += 1;
                    break;
                }
                idx += 1;
            }
            spans.push(Span::styled(&rhs[start..idx], Style::default().fg(theme.ok_bright)));
            continue;
        }
        if matches!(ch, b'[' | b']' | b'{' | b'}' | b',')
        {
            spans.push(Span::styled(&rhs[idx..idx + 1], Style::default().fg(theme.subtle)));
            idx += 1;
            continue;
        }
        if ch.is_ascii_whitespace()
        {
            spans.push(scan_whitespace_span(rhs, &mut idx));
            continue;
        }
        let start = idx;
        while idx < bytes.len()
            && !bytes[idx].is_ascii_whitespace()
            && !matches!(bytes[idx], b'#' | b'"' | b'\'' | b'[' | b']' | b'{' | b'}' | b',')
        {
            idx += 1;
        }
        let tok = &rhs[start..idx];
        let col = if matches!(tok, "true" | "false") || tok.starts_with(|c: char| c.is_ascii_digit())
        {
            theme.warn_bright
        }
        else
        {
            theme.text
        };
        spans.push(Span::styled(tok, Style::default().fg(col)));
    }
    spans
}

/// Syntax-highlights an `nftables` script for Tab 3's preview pane using `theme`.
pub fn highlight_nft<'a>(script: &'a str, theme: &Theme) -> Vec<Line<'a>>
{
    script
        .lines()
        .map(|l| highlight_nft_line(l, theme))
        .collect()
}

/// Highlights a single `nftables` rule or block header line.
fn highlight_nft_line<'a>(line: &'a str, theme: &Theme) -> Line<'a>
{
    let trimmed = line.trim_start();
    if trimmed.is_empty()
    {
        return Line::default();
    }
    if trimmed.starts_with('#')
    {
        return Line::from(Span::styled(line, Style::default().fg(theme.muted)));
    }
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len()
    {
        let ch = bytes[idx];
        if ch == b'#'
        {
            spans.push(Span::styled(&line[idx..], Style::default().fg(theme.muted)));
            break;
        }
        if ch.is_ascii_whitespace()
        {
            spans.push(scan_whitespace_span(line, &mut idx));
            continue;
        }
        if matches!(ch, b'{' | b'}' | b',' | b';')
        {
            spans.push(Span::styled(&line[idx..idx + 1], Style::default().fg(theme.subtle)));
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < bytes.len()
            && !bytes[idx].is_ascii_whitespace()
            && !matches!(bytes[idx], b'#' | b'{' | b'}' | b',' | b';')
        {
            idx += 1;
        }
        let tok = &line[start..idx];
        spans.push(Span::styled(tok, nft_token_style(tok, theme)));
    }
    Line::from(spans)
}

/// Maps one `nftables` token to its syntax color and weight from `theme`.
fn nft_token_style(tok: &str, theme: &Theme) -> Style
{
    if matches!(
        tok,
        "table"
            | "chain"
            | "flush"
            | "delete"
            | "add"
            | "type"
            | "hook"
            | "priority"
            | "policy"
            | "inet"
            | "ip"
            | "ip6"
            | "filter"
    )
    {
        Style::default()
            .fg(theme.special_bright)
            .add_modifier(Modifier::BOLD)
    }
    else if matches!(tok, "accept" | "drop" | "return")
    {
        Style::default()
            .fg(theme.ok_bright)
            .add_modifier(Modifier::BOLD)
    }
    else if matches!(
        tok,
        "meta"
            | "mark"
            | "tcp"
            | "udp"
            | "dport"
            | "sport"
            | "ct"
            | "original"
            | "packets"
            | "flags"
            | "queue"
            | "to"
            | "bypass"
            | "mangle"
    )
    {
        Style::default().fg(theme.accent_bright)
    }
    else if tok.starts_with("0x")
        || tok
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-')
    {
        Style::default().fg(theme.warn_bright)
    }
    else if matches!(tok, "&" | "!=" | "==" | "and" | "or")
    {
        Style::default().fg(theme.subtle)
    }
    else
    {
        Style::default().fg(theme.text)
    }
}
