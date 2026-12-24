//! `ratatui` widgets and hex dump renderer for Tab 2's live Packet Inspector.

/// Interior-mutable scroll bound cache updated when rendering scrollable payload dumps.
use std::cell::Cell;
/// Hex dump formatting into single-allocation strings.
use std::fmt::Write as _;

/// `ratatui` overlay, layout, styling, and table/paragraph widgets.
use ratatui::{
    Frame,
    layout::{Constraint, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell as TableCell, Paragraph, Row, Table, Wrap},
};

/// Shared packet record and outcome verdict rendered in the inspector.
use crate::telemetry::{PacketRecord, PacketVerdict};
/// Live inspector state rendered here.
use crate::tui::run::inspect::PacketInspectorState;
/// Configurable TUI color palette.
use crate::tui::theme::config::Theme;
/// Shared theme panel border and centered detail modal shell helpers.
use crate::tui::theme::{
    clamped_centered_rect, lines_plain_text, panel_block, render_detail_modal_shell_sized,
    render_detail_scroll_footer,
};
/// Shared visible-window slice helper aligned with mouse hit-testing and inline cursor formatter.
use crate::tui::types::{format_inline_cursor_value, visible_window, wrapped_visual_lines};

/// Maps a [`PacketVerdict`] to its terminal badge color from `theme`.
const fn verdict_color(verdict: PacketVerdict, theme: &Theme) -> Color
{
    match verdict
    {
        PacketVerdict::Pass => theme.ok_bright,
        PacketVerdict::Reasm => theme.accent_bright,
        PacketVerdict::Modify => theme.warn_bright,
        PacketVerdict::Desync => theme.special_bright,
    }
}

/// Formats `bytes` into classic 16-byte-wide `OFFSET: HEX  |ASCII|` lines.
pub fn format_hex_dump(bytes: &[u8]) -> Vec<String>
{
    if bytes.is_empty()
    {
        return vec!["(empty payload)".to_owned()];
    }
    bytes
        .chunks(16)
        .enumerate()
        .map(|(row, chunk)| {
            let mut line = String::with_capacity(76);
            let _ = write!(line, "{:04x}: ", row * 16);
            for i in 0..16
            {
                if let Some(&b) = chunk.get(i)
                {
                    let _ = write!(line, "{b:02x} ");
                }
                else
                {
                    line.push_str("   ");
                }
                if i == 7
                {
                    line.push(' ');
                }
            }
            line.push_str(" |");
            for &b in chunk
            {
                line.push(if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' });
            }
            line.push('|');
            line
        })
        .collect()
}

/// Builds one styled table row for a captured packet record.
fn build_inspector_row<'a>(rec: &'a PacketRecord, selected: bool, theme: &Theme) -> Row<'a>
{
    let dim = if selected { theme.subtle } else { theme.muted };
    let dir_col = if rec.direction == "OUT"
    {
        theme.info
    }
    else if rec.direction == "IN"
    {
        theme.ok_bright
    }
    else
    {
        theme.subtle
    };
    let proto_col = match rec
        .proto
        .as_str()
    {
        "TCP" => theme.accent_bright,
        "UDP" => theme.special_bright,
        "ICMP" => theme.warn_bright,
        _ => theme.subtle,
    };
    let row_style = if selected
    {
        Style::default()
            .bg(theme.highlight_bg)
            .fg(theme.text)
            .add_modifier(Modifier::BOLD)
    }
    else
    {
        Style::default().fg(theme.text)
    };
    let flow = Line::from(vec![
        Span::styled(
            rec.src
                .as_str(),
            Style::default().fg(theme.text),
        ),
        Span::styled(" -> ", Style::default().fg(dim)),
        Span::styled(
            rec.dst
                .as_str(),
            Style::default().fg(theme.accent_bright),
        ),
    ]);
    let body_col = if selected { theme.text } else { theme.subtle };
    Row::new([
        TableCell::from(
            rec.seq
                .to_string(),
        )
        .style(Style::default().fg(dim)),
        TableCell::from(
            rec.direction
                .as_str(),
        )
        .style(
            Style::default()
                .fg(dir_col)
                .add_modifier(Modifier::BOLD),
        ),
        TableCell::from(
            rec.proto
                .as_str(),
        )
        .style(Style::default().fg(proto_col)),
        TableCell::from(flow),
        TableCell::from(format!("{}B", rec.payload_len)).style(Style::default().fg(body_col)),
        TableCell::from(
            rec.verdict
                .label(),
        )
        .style(
            Style::default()
                .fg(verdict_color(rec.verdict, theme))
                .add_modifier(Modifier::BOLD),
        ),
        TableCell::from(
            rec.info
                .as_str(),
        )
        .style(Style::default().fg(body_col)),
    ])
    .style(row_style)
}

/// Builds the Packet Inspector border color and styled title line showing pause/filter status.
fn build_inspector_title<'a>(
    inspector: &PacketInspectorState,
    focused: bool,
    visible_len: usize,
    theme: &Theme,
) -> (Color, Line<'a>)
{
    let (state_tag, state_col, border_col) = if inspector.paused
    {
        ("PAUSED", theme.warn_bright, theme.warn)
    }
    else if focused
    {
        ("LIVE", theme.ok_bright, theme.accent_bright)
    }
    else
    {
        ("LIVE", theme.ok_bright, theme.frame)
    };
    let mut title_spans = vec![
        Span::styled(
            " Packet Inspector [",
            Style::default()
                .fg(theme.info)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            state_tag,
            Style::default()
                .fg(state_col)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | filter: ", Style::default().fg(theme.subtle)),
        Span::styled(
            inspector
                .filter
                .label(),
            Style::default()
                .fg(theme.special_bright)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if inspector.filter_editing
        || !inspector
            .filter_query
            .is_empty()
    {
        let display = if inspector.filter_editing
        {
            format_inline_cursor_value(&inspector.filter_query, inspector.filter_cursor)
        }
        else
        {
            inspector
                .filter_query
                .clone()
        };
        title_spans.push(Span::styled(" | /: ", Style::default().fg(theme.subtle)));
        title_spans.push(Span::styled(
            display,
            Style::default()
                .fg(theme.warn_bright)
                .add_modifier(Modifier::BOLD),
        ));
    }
    title_spans.push(Span::styled(" | ", Style::default().fg(theme.subtle)));
    title_spans.push(Span::styled(format!("{visible_len} shown"), Style::default().fg(theme.accent_bright)));
    title_spans.push(Span::styled(
        "] ",
        Style::default()
            .fg(theme.info)
            .add_modifier(Modifier::BOLD),
    ));
    (border_col, Line::from(title_spans))
}

/// Renders the live scrollable Packet Inspector table on Tab 2 using `theme`.
pub fn draw_packet_inspector(
    frame: &mut Frame,
    area: Rect,
    inspector: &PacketInspectorState,
    focused: bool,
    theme: &Theme,
)
{
    let visible = inspector.visible_packets();
    let capacity = usize::from(
        area.height
            .saturating_sub(3),
    )
    .max(1);
    let clamped_sel = inspector
        .selected
        .min(
            visible
                .len()
                .saturating_sub(1),
        );
    let (start, end) = visible_window(visible.len(), clamped_sel, capacity);

    let header = Row::new(["#", "Dir", "Proto", "Flow", "Len", "Verdict", "Info"]).style(
        Style::default()
            .fg(theme.warn_bright)
            .bg(theme.highlight_bg)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = visible
        .iter()
        .enumerate()
        .take(end)
        .skip(start)
        .map(|(idx, rec)| build_inspector_row(rec, idx == clamped_sel, theme))
        .collect();

    let widths = [
        Constraint::Length(5),
        Constraint::Length(4),
        Constraint::Length(5),
        Constraint::Percentage(36),
        Constraint::Length(6),
        Constraint::Length(7),
        Constraint::Percentage(34),
    ];
    let (border_col, title) = build_inspector_title(inspector, focused, visible.len(), theme);
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border_col))
                .title(title),
        );
    frame.render_widget(table, area);
}

/// Formats `bytes` into colorized 16-byte-wide hex + ASCII lines matching [`format_hex_dump`].
fn hex_dump_lines(bytes: &[u8], theme: &Theme) -> Vec<Line<'static>>
{
    if bytes.is_empty()
    {
        return vec![Line::from(Span::styled("(empty payload)", Style::default().fg(theme.muted)))];
    }
    bytes
        .chunks(16)
        .enumerate()
        .map(|(row, chunk)| {
            let mut spans =
                vec![Span::styled(format!("{:04x}: ", row * 16), Style::default().fg(theme.accent_bright))];
            for i in 0..16
            {
                if let Some(&b) = chunk.get(i)
                {
                    let col = if b == 0 { theme.muted } else { theme.text };
                    spans.push(Span::styled(format!("{b:02x} "), Style::default().fg(col)));
                }
                else
                {
                    spans.push(Span::raw("   "));
                }
                if i == 7
                {
                    spans.push(Span::raw(" "));
                }
            }
            spans.push(Span::styled(" |", Style::default().fg(theme.muted)));
            for &b in chunk
            {
                if b.is_ascii_graphic() || b == b' '
                {
                    spans.push(Span::styled((b as char).to_string(), Style::default().fg(theme.ok_bright)));
                }
                else
                {
                    spans.push(Span::styled(".", Style::default().fg(theme.muted)));
                }
            }
            spans.push(Span::styled("|", Style::default().fg(theme.muted)));
            Line::from(spans)
        })
        .collect()
}

/// Renders a centered floating detail modal showing headers and hex/ASCII dump for `rec`.
pub fn draw_packet_detail_modal(frame: &mut Frame, rec: &PacketRecord, theme: &Theme)
{
    draw_packet_detail_modal_scrolled(frame, rec, 0, None, theme);
}

/// Renders a centered floating detail modal with vertical scrolling over the payload dump.
pub(crate) fn draw_packet_detail_modal_scrolled(
    frame: &mut Frame,
    rec: &PacketRecord,
    scroll: u16,
    max_scroll_cache: Option<&Cell<u16>>,
    theme: &Theme,
)
{
    let v_col = verdict_color(rec.verdict, theme);
    let title = format!(
        " Packet #{} Detail [{}] ",
        rec.seq,
        rec.verdict
            .label()
    );
    let key_st = Style::default()
        .fg(theme.info)
        .add_modifier(Modifier::BOLD);
    let prof_span = match &rec.profile
    {
        Some(name) => Span::styled(
            name.as_str(),
            Style::default()
                .fg(theme.special_bright)
                .add_modifier(Modifier::BOLD),
        ),
        None if rec.verdict == PacketVerdict::Reasm => Span::styled(
            "none (multi-segment TLS/QUIC reassembled & re-sent raw)",
            Style::default().fg(theme.accent_bright),
        ),
        None => Span::styled("none", Style::default().fg(theme.muted)),
    };
    let mut meta = vec![
        Line::from(vec![
            Span::styled("Flow    : ", key_st),
            Span::styled(
                format!("{} {} -> {} ", rec.direction, rec.src, rec.dst),
                Style::default().fg(theme.accent_bright),
            ),
            Span::styled(format!("(iface: {})", rec.iface), Style::default().fg(theme.warn_bright)),
        ]),
        Line::from(vec![
            Span::styled("L3/Mark : ", key_st),
            Span::styled(
                format!(
                    "{}  ttl={}  fwmark=0x{:08x}  payload={} bytes",
                    rec.proto, rec.ttl, rec.fwmark, rec.payload_len
                ),
                Style::default().fg(theme.warn_bright),
            ),
        ]),
        Line::from(vec![Span::styled("Profile : ", key_st), prof_span]),
        Line::from(vec![
            Span::styled("Info    : ", key_st),
            Span::styled(
                rec.info
                    .as_str(),
                Style::default().fg(theme.text),
            ),
        ]),
    ];
    if let Some(tcp) = &rec.tcp_detail
    {
        meta.push(Line::from(vec![
            Span::styled("TCP     : ", key_st),
            Span::styled(tcp.as_str(), Style::default().fg(theme.ok_bright)),
        ]));
    }
    let inner_w = usize::from(
        clamped_centered_rect(frame.area(), 82, 40, 20, 12)
            .width
            .saturating_sub(2),
    )
    .max(1);
    let meta_text = lines_plain_text(&meta);
    let meta_h = u16::try_from(wrapped_visual_lines(&meta_text, inner_w)).unwrap_or(8);
    let rows = render_detail_modal_shell_sized(frame, title, v_col, meta_h);
    frame.render_widget(Paragraph::new(meta).wrap(Wrap { trim: true }), rows[0]);

    let dump_lines = hex_dump_lines(&rec.payload_preview, theme);
    let dump_view_h = usize::from(
        rows[1]
            .height
            .saturating_sub(2),
    )
    .max(1);
    let max_scroll = u16::try_from(
        dump_lines
            .len()
            .saturating_sub(dump_view_h),
    )
    .unwrap_or(u16::MAX);
    if let Some(cache) = max_scroll_cache
    {
        cache.set(max_scroll);
    }
    let dump = Paragraph::new(dump_lines)
        .scroll((scroll.min(max_scroll), 0))
        .block(panel_block(" Payload Preview (first 128B) ", theme.frame, theme.accent_bright));
    frame.render_widget(dump, rows[1]);

    render_detail_scroll_footer(frame, rows[2], theme);
}
