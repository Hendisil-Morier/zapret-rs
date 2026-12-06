//! Centered floating checkbox/radio checklist modal renderer and geometry for Tab 5 Install/Uninstall.

/// Keyboard primitives for navigating and toggling checklist rows and swapping focus.
use crossterm::event::{KeyCode, KeyEvent};
/// `ratatui` layout, styling, text spans, and bordered paragraph/list widgets.
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
};

/// Modal metadata, popup frame chrome, bordered notice box, and masked password input widgets.
use crate::tui::modal::{
    AuthModal, ModalKeyResult, ModalPurpose, auth_modal_metadata, draw_bordered_notice,
    draw_cursor_input_box, draw_popup_chrome,
};
/// Shared centered popup clamping and footer keycap badge formatting helpers.
use crate::tui::theme::{clamped_centered_rect, styled_key_hints};
/// Active configurable color palette.
use crate::tui::theme_config::Theme;

/// Footer action chip strip shown at the bottom of the interactive Install/Uninstall modal.
pub(crate) fn install_modal_hint(purpose: ModalPurpose, needs_password: bool) -> &'static str
{
    match (purpose, needs_password)
    {
        (ModalPurpose::InstallHost, true) =>
        {
            "[Up/Down] Move   [Space] Toggle   [Tab] Password   [Enter] Install   [Esc] Cancel"
        }
        (ModalPurpose::InstallHost, false) =>
        {
            "[Up/Down] Move   [Space] Toggle   [Enter] Install   [Esc] Cancel"
        }
        (ModalPurpose::UninstallHost, true) =>
        {
            "[Up/Down] Move   [Space] Toggle   [Tab] Password   [Enter] Uninstall   [Esc] Cancel"
        }
        (ModalPurpose::UninstallHost, false) =>
        {
            "[Up/Down] Move   [Space] Toggle   [Enter] Uninstall   [Esc] Cancel"
        }
        _ => "",
    }
}

/// Computes outer popup bounds, 6 internal layout regions, and footer hint string for checklist modals.
pub(crate) fn install_modal_layout(
    area: Rect,
    option_count: usize,
    purpose: ModalPurpose,
    needs_password: bool,
) -> (Rect, [Rect; 6], &'static str)
{
    let opt_box_h = u16::try_from(option_count)
        .unwrap_or(8)
        .saturating_add(2);
    let max_h = opt_box_h.saturating_add(11);
    let popup = clamped_centered_rect(area, 78, 36, max_h, 12);
    let inner = Block::default()
        .borders(Borders::ALL)
        .inner(popup);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(opt_box_h),
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .split(inner);
    let hint = install_modal_hint(purpose, needs_password);
    (popup, [rows[0], rows[1], rows[2], rows[3], rows[4], rows[5]], hint)
}

/// Renders the bordered option checklist panel with radio `(o)` / `( )` and checkbox `[x]` / `[ ]` ticks.
fn draw_option_checklist(frame: &mut Frame, area: Rect, modal: &AuthModal, t: &Theme)
{
    let title = if modal.checklist_focus { " Options (Space to toggle) " } else { " Options " };
    let border_col = if modal.checklist_focus { t.accent_bright } else { t.frame };
    let lines: Vec<Line<'static>> = modal
        .options
        .iter()
        .enumerate()
        .map(|(idx, opt)| {
            let selected = idx == modal.selected_option;
            let cursor = if selected && modal.checklist_focus { "> " } else { "  " };
            let tick = match (opt.is_radio, opt.checked)
            {
                (true, true) => "(o)",
                (true, false) => "( )",
                (false, true) => "[x]",
                (false, false) => "[ ]",
            };
            let tick_style = if opt.checked
            {
                Style::default()
                    .fg(t.ok_bright)
                    .add_modifier(Modifier::BOLD)
            }
            else
            {
                Style::default().fg(t.muted)
            };
            let row_bg = if selected && modal.checklist_focus
            {
                Style::default()
                    .bg(t.highlight_bg)
                    .add_modifier(Modifier::BOLD)
            }
            else
            {
                Style::default()
            };
            Line::from(vec![
                Span::styled(cursor, Style::default().fg(t.accent_bright)),
                Span::styled(tick, tick_style),
                Span::raw(" "),
                Span::styled(opt.label, Style::default().fg(t.text)),
            ])
            .style(row_bg)
        })
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_col))
        .title(Span::styled(title, Style::default().fg(border_col)));
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// Renders the interactive checkbox Install or Uninstall overlay onto `frame`.
pub(crate) fn draw_install_modal(frame: &mut Frame, modal: &AuthModal, t: &Theme)
{
    let (popup, rows, hint) = install_modal_layout(
        frame.area(),
        modal
            .options
            .len(),
        modal.purpose,
        modal.needs_password,
    );
    let (title, summary, border_col, _) = auth_modal_metadata(modal.purpose, t);
    draw_popup_chrome(frame, popup, title, border_col, t);

    frame.render_widget(
        Paragraph::new(Span::styled(summary, Style::default().fg(t.text))).wrap(Wrap { trim: true }),
        rows[0],
    );
    draw_option_checklist(frame, rows[1], modal, t);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Command: ", Style::default().fg(t.subtle)),
            Span::styled(
                modal
                    .command_preview
                    .as_str(),
                Style::default().fg(t.accent_bright),
            ),
        ]))
        .wrap(Wrap { trim: true }),
        rows[2],
    );

    if modal.needs_password
    {
        let masked = "*".repeat(modal.password_len());
        let pw_border = if !modal.checklist_focus { t.warn_bright } else { t.frame };
        let pw_title = if modal.checklist_focus { " sudo password (Tab) " } else { " sudo password " };
        draw_cursor_input_box(frame, rows[3], pw_title, pw_border, &masked, masked.len(), t);
    }
    else if cfg!(windows)
    {
        let msg = if modal.purpose == ModalPurpose::InstallHost
            && !modal
                .command_preview
                .contains("--task")
            && !modal
                .command_preview
                .contains("--service")
        {
            " Copies binary and bundled Lua locally without elevation."
        }
        else
        {
            " Runs installer with Administrator privileges via UAC prompt."
        };
        draw_bordered_notice(frame, rows[3], msg, t.ok_bright, t.ok);
    }
    else if modal
        .command_preview
        .contains("--no-caps")
        && !modal
            .command_preview
            .contains("/usr/local")
        && !modal
            .command_preview
            .contains("--systemd")
    {
        draw_bordered_notice(
            frame,
            rows[3],
            " Unprivileged user-prefix (~/.local) operation: press Enter to run.",
            t.ok_bright,
            t.ok,
        );
    }
    else
    {
        draw_bordered_notice(
            frame,
            rows[3],
            " sudo credentials cached: press Enter to run immediately.",
            t.ok_bright,
            t.ok,
        );
    }

    if let Some(err) = &modal.error
    {
        frame.render_widget(
            Paragraph::new(Span::styled(err.as_str(), Style::default().fg(t.err_bright))),
            rows[4],
        );
    }
    frame.render_widget(Paragraph::new(Line::from(styled_key_hints(hint, t))), rows[5]);
}

/// Handles checklist navigation, row toggling, and checklist/password focus swaps cleanly.
pub(crate) fn handle_install_checklist_key(modal: &mut AuthModal, key: KeyEvent) -> Option<ModalKeyResult>
{
    if !matches!(modal.purpose, ModalPurpose::InstallHost | ModalPurpose::UninstallHost)
        || modal
            .options
            .is_empty()
    {
        return None;
    }
    if key.code == KeyCode::Tab
    {
        if modal.needs_password
        {
            modal.checklist_focus = !modal.checklist_focus;
            modal.error = None;
        }
        return Some(ModalKeyResult::KeepOpen);
    }
    if !modal.checklist_focus
    {
        return None;
    }
    match key.code
    {
        KeyCode::Up | KeyCode::Char('k') => Some(ModalKeyResult::MoveOption(-1)),
        KeyCode::Down | KeyCode::Char('j') => Some(ModalKeyResult::MoveOption(1)),
        KeyCode::Char(' ') => Some(ModalKeyResult::ToggleOption),
        _ => Some(ModalKeyResult::KeepOpen),
    }
}
