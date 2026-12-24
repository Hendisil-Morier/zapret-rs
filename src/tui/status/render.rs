//! Pure `ratatui` widget rendering for Tab 5 (`Status`: operational component health checks).

/// `ratatui` frame, layout, styling, text, and table/detail widgets.
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Cell, Paragraph, Row, Table, Wrap},
};

/// Shared horizontal scrolling window helper reused from Tab 1.
use crate::tui::finder::render_form::windowed_text;
/// Application state holding cached component checks and selected row index.
use crate::tui::state::AppState;
/// Three-state health enum rendered as colored `[OK]` / `[WARN]` / `[ERR]` badges.
use crate::tui::status::check::ComponentHealth;
/// Shared panel border builder for Tab 5 cards.
use crate::tui::theme::panel_block;
/// Shared visible-window slice helper aligned with mouse hit-testing.
use crate::tui::types::visible_window;

/// Builds one styled table row for a [`ComponentCheck`] item.
fn build_status_row<'a>(
    item: &'a crate::tui::status::check::ComponentCheck,
    selected: bool,
    hscroll: usize,
    summary_width: usize,
    t: &crate::tui::theme::config::Theme,
) -> Row<'a>
{
    let (badge, badge_col) = match item.health
    {
        ComponentHealth::Ok => ("[OK]", t.ok_bright),
        ComponentHealth::Warn => ("[WARN]", t.warn_bright),
        ComponentHealth::Err => ("[ERR]", t.err_bright),
    };
    let row_style = if selected
    {
        Style::default()
            .bg(t.highlight_bg)
            .add_modifier(Modifier::BOLD)
    }
    else
    {
        Style::default()
    };
    let summary = windowed_text(
        item.summary
            .as_str(),
        None,
        hscroll,
        summary_width,
    );
    Row::new(vec![
        Cell::from(Span::styled(item.name, Style::default().fg(t.accent_bright))),
        Cell::from(Span::styled(
            badge,
            Style::default()
                .fg(badge_col)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(summary, Style::default().fg(t.text))),
    ])
    .style(row_style)
}

/// Splits Tab 5 vertical body geometry into `[component_table, detail_panel]`.
pub(crate) fn split_status_tab_rows(area: Rect) -> [Rect; 2]
{
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(5)])
        .split(area);
    [rows[0], rows[1]]
}

/// Formats clickable Tab 5 `[Install]` and `[Uninstall]` action chips using active keybinds.
pub(crate) fn status_action_chips(state: &AppState) -> (String, String, String)
{
    let install_chip = format!(
        "[{}] Install",
        state
            .keybinds
            .status
            .install
            .primary_label()
    );
    let uninstall_chip = format!(
        "[{}] Uninstall",
        state
            .keybinds
            .status
            .uninstall
            .primary_label()
    );
    let bar = format!(" {install_chip}  {uninstall_chip} ");
    (bar, install_chip, uninstall_chip)
}

/// Renders Tab 5: operational component table and selected-row remediation/detail panel.
pub fn draw_status_tab(frame: &mut Frame, area: Rect, state: &AppState)
{
    let t = &state.theme;
    let rows = split_status_tab_rows(area);

    let summary_width = rows[0]
        .width
        .saturating_sub(32) as usize;
    state
        .status
        .summary_width
        .set(u16::try_from(summary_width).unwrap_or(u16::MAX));
    let capacity = usize::from(
        rows[0]
            .height
            .saturating_sub(3),
    )
    .max(1);
    let len = state
        .status
        .checks
        .len();
    let clamped_sel = state
        .status
        .selected
        .min(len.saturating_sub(1));
    let (start, end) = visible_window(len, clamped_sel, capacity);
    let table_rows: Vec<Row<'_>> = state
        .status
        .checks
        .iter()
        .enumerate()
        .take(end)
        .skip(start)
        .map(|(idx, item)| {
            let selected = idx == clamped_sel;
            let hscroll = if selected
            {
                state
                    .status
                    .hscroll
            }
            else
            {
                0
            };
            build_status_row(item, selected, hscroll, summary_width, t)
        })
        .collect();

    let header = Row::new(["Component", "Status", "Summary"]).style(
        Style::default()
            .fg(t.info)
            .add_modifier(Modifier::BOLD),
    );
    let table = Table::new(table_rows, [Constraint::Length(18), Constraint::Length(8), Constraint::Min(24)])
        .header(header)
        .block(panel_block(" Operational Component Status ", t.accent_bright, t.info));
    frame.render_widget(table, rows[0]);

    let detail_lines = if let Some(sel) = state
        .status
        .checks
        .get(
            state
                .status
                .selected,
        )
    {
        vec![Line::from(vec![
            Span::styled(
                format!("{}: ", sel.name),
                Style::default()
                    .fg(t.accent_bright)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                sel.detail
                    .as_str(),
                Style::default().fg(t.text),
            ),
        ])]
    }
    else
    {
        vec![Line::from(Span::styled("No operational checks collected yet.", Style::default().fg(t.subtle)))]
    };
    let (_, install_chip, uninstall_chip) = status_action_chips(state);
    let action_title = Line::from(vec![
        Span::raw(" "),
        Span::styled(
            install_chip,
            Style::default()
                .fg(t.accent_bright)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            uninstall_chip,
            Style::default()
                .fg(t.warn_bright)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
    ]);
    let detail = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: true })
        .block(panel_block(" Component Details ", t.frame, t.info).title_bottom(action_title));
    frame.render_widget(detail, rows[1]);
}
