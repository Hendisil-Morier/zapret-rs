//! Centered floating plain-text prompt modal for Blacklist, Auto Hostlist, and Web UI actions.

/// Keyboard event modifiers and key codes handled while the prompt popup has focus.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
/// `ratatui` overlay widgets, layout, bordered inputs, and styled spans.
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
};

/// Selectable profile metadata shown inside targeted `Scanned Only` prompt modals.
use crate::tools::ProfileTargetInfo;
/// Shared popup chrome and cursor input box helpers reused across modals.
use crate::tui::modal::{draw_cursor_input_box, draw_popup_chrome};
/// Shared centered popup clamping and keycap badge styling helpers.
use crate::tui::theme::{clamped_centered_rect, styled_key_hints};
/// Active configurable TUI color palette.
use crate::tui::theme_config::Theme;
/// Shared inline text buffer editor, cursor stepping, visible windowing, and outcome signal.
use crate::tui::types::{
    TextInputOutcome, handle_inline_text_key_with_cursor, step_selection, visible_window,
};

/// Target operation performed when [`PromptModal`] submits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptKind
{
    /// Exclude a domain from DPI bypass across all profiles (`hostlist_exclude_domains`).
    BlacklistDomain,
    /// Append a blocked domain to the configured `autohostlist.txt` file.
    AddAutoHostlist,
    /// Add or transfer a domain into operator-selected `[[profiles]].hostlist_domains` entries.
    AddTargetedDomain,
    /// Choose LAN (`0.0.0.0:8787`) or localhost (`127.0.0.1:8787`) binding to start the Web UI.
    LaunchWebUi,
}

/// Keyboard handling result returned by [`PromptModal::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptKeyResult
{
    /// Input consumed; keep modal open.
    KeepOpen,
    /// Dismissed via `Esc` or `Ctrl+c`.
    Close,
    /// Confirmed via `Enter`.
    Submit,
}

/// Centered plain-text input modal for Tab 6 domain list and Web UI management.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptModal
{
    /// Target operation selector.
    pub kind: PromptKind,
    /// Plain-text user input buffer (domain hostname).
    pub input: String,
    /// Byte cursor inside `input`.
    pub cursor: usize,
    /// Optional inline validation error displayed below the input field.
    pub error: Option<String>,
    /// Selectable `(profile_index, display_label, checked)` rows for [`PromptKind::AddTargetedDomain`].
    pub target_profiles: Vec<(usize, String, bool)>,
    /// Highlighted row inside [`Self::target_profiles`].
    pub profile_cursor: usize,
    /// `true` when `Tab` shifted keyboard focus to [`Self::target_profiles`].
    pub list_focus: bool,
    /// When `true`, submitting [`PromptKind::AddTargetedDomain`] also removes `input` from Blacklist.
    pub remove_from_blacklist: bool,
}

impl PromptModal
{
    /// Opens a fresh prompt modal for `kind`.
    pub fn open(kind: PromptKind) -> Self
    {
        Self {
            kind,
            input: String::new(),
            cursor: 0,
            error: None,
            target_profiles: Vec::new(),
            profile_cursor: 0,
            list_focus: false,
            remove_from_blacklist: false,
        }
    }

    /// Opens a [`PromptKind::AddTargetedDomain`] modal pre-checking profile `#0` and optionally pre-filling `prefill`.
    pub fn open_targeted(
        profiles: &[ProfileTargetInfo],
        prefill: Option<&str>,
        remove_from_blacklist: bool,
    ) -> Self
    {
        let input = prefill
            .unwrap_or("")
            .to_owned();
        let cursor = input.len();
        let target_profiles = profiles
            .iter()
            .enumerate()
            .map(|(i, p)| (p.index, p.display_row(), i == 0))
            .collect();
        Self {
            kind: PromptKind::AddTargetedDomain,
            input,
            cursor,
            error: None,
            target_profiles,
            profile_cursor: 0,
            list_focus: prefill.is_some(),
            remove_from_blacklist,
        }
    }

    /// Toggles the target profile at visible offset `vis_row` inside a `cap`-row viewport.
    pub(crate) fn toggle_profile_at_visible_row(&mut self, vis_row: usize, cap: usize)
    {
        if self
            .target_profiles
            .is_empty()
            || cap == 0
        {
            return;
        }
        let (start, _) = visible_window(
            self.target_profiles
                .len(),
            self.profile_cursor,
            cap,
        );
        let idx = start.saturating_add(vis_row);
        if let Some(item) = self
            .target_profiles
            .get_mut(idx)
        {
            item.2 = !item.2;
            self.profile_cursor = idx;
            self.list_focus = true;
            self.error = None;
        }
    }

    /// Handles keyboard focus swap, list cursor, and profile toggles inside `AddTargetedDomain`.
    fn handle_targeted_prompt_key(&mut self, key: KeyEvent) -> PromptKeyResult
    {
        if key.code == KeyCode::Tab
            && !self
                .target_profiles
                .is_empty()
        {
            self.list_focus = !self.list_focus;
            self.error = None;
            return PromptKeyResult::KeepOpen;
        }
        if !self.list_focus
        {
            return self.handle_inline_domain_key(key);
        }
        match key.code
        {
            KeyCode::Esc => PromptKeyResult::Close,
            KeyCode::Enter => PromptKeyResult::Submit,
            KeyCode::Up =>
            {
                self.profile_cursor = step_selection(
                    self.profile_cursor,
                    self.target_profiles
                        .len(),
                    -1,
                );
                PromptKeyResult::KeepOpen
            }
            KeyCode::Down =>
            {
                self.profile_cursor = step_selection(
                    self.profile_cursor,
                    self.target_profiles
                        .len(),
                    1,
                );
                PromptKeyResult::KeepOpen
            }
            KeyCode::Char(' ') =>
            {
                if let Some(row) = self
                    .target_profiles
                    .get_mut(self.profile_cursor)
                {
                    row.2 = !row.2;
                }
                self.error = None;
                PromptKeyResult::KeepOpen
            }
            _ => PromptKeyResult::KeepOpen,
        }
    }

    /// Handles text-editing keys inside the single-line domain input field.
    fn handle_inline_domain_key(&mut self, key: KeyEvent) -> PromptKeyResult
    {
        match handle_inline_text_key_with_cursor(&mut self.input, &mut self.cursor, key)
        {
            TextInputOutcome::Cancelled => PromptKeyResult::Close,
            TextInputOutcome::Submitted => PromptKeyResult::Submit,
            TextInputOutcome::Edited =>
            {
                self.error = None;
                PromptKeyResult::KeepOpen
            }
            TextInputOutcome::Ignored => PromptKeyResult::KeepOpen,
        }
    }

    /// Consumes and clears keyboard events when this modal is active.
    pub fn handle_key(&mut self, key: KeyEvent) -> PromptKeyResult
    {
        if key
            .modifiers
            .contains(KeyModifiers::CONTROL)
            && key.code == KeyCode::Char('c')
        {
            return PromptKeyResult::Close;
        }
        match self.kind
        {
            PromptKind::LaunchWebUi => match key.code
            {
                KeyCode::Esc => PromptKeyResult::Close,
                KeyCode::Enter | KeyCode::Char('1') =>
                {
                    self.input = "lan".to_owned();
                    PromptKeyResult::Submit
                }
                KeyCode::Char('l' | 'L' | '2') =>
                {
                    self.input = "local".to_owned();
                    PromptKeyResult::Submit
                }
                _ => PromptKeyResult::KeepOpen,
            },
            PromptKind::AddTargetedDomain => self.handle_targeted_prompt_key(key),
            PromptKind::BlacklistDomain | PromptKind::AddAutoHostlist => self.handle_inline_domain_key(key),
        }
    }
}

/// Computes outer `popup` rect, inner `[rows; 5]`, and footer `hint` string for [`PromptModal`].
pub(crate) fn prompt_modal_layout_with_count(
    area: Rect,
    kind: PromptKind,
    target_count: usize,
) -> (Rect, [Rect; 5], &'static str)
{
    let list_h = if kind == PromptKind::AddTargetedDomain
    {
        u16::try_from(target_count.clamp(1, 5))
            .unwrap_or(5)
            .saturating_add(2)
    }
    else
    {
        0
    };
    let max_h = if kind == PromptKind::AddTargetedDomain { 12 + list_h } else { 12 };
    let popup = clamped_centered_rect(area, 76, 24, max_h, 9);
    let inner = Block::default()
        .borders(Borders::ALL)
        .inner(popup);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(list_h),
            Constraint::Length(1),
            Constraint::Min(2),
        ])
        .split(inner);
    let hint = match kind
    {
        PromptKind::BlacklistDomain => "[Enter] Blacklist Domain   [Esc] Cancel",
        PromptKind::AddAutoHostlist => "[Enter] Add Domain   [Esc] Cancel",
        PromptKind::AddTargetedDomain =>
        {
            "[Tab] Profiles   [Space] Toggle   [Enter] Save Domain   [Esc] Cancel"
        }
        PromptKind::LaunchWebUi => "[Enter] LAN (0.0.0.0:8787)  [l] Localhost (127.0.0.1:8787)  [Esc] Cancel",
    };
    (popup, [rows[0], rows[1], rows[2], rows[3], rows[4]], hint)
}

/// Renders the selectable `[[profiles]]` checkbox list inside [`PromptKind::AddTargetedDomain`].
fn draw_target_profile_list(frame: &mut Frame, area: Rect, modal: &PromptModal, t: &Theme)
{
    let border_col = if modal.list_focus { t.accent_bright } else { t.frame };
    let title = if modal.list_focus
    {
        " Target [[profiles]] (Space to toggle) "
    }
    else
    {
        " Target [[profiles]] (Tab) "
    };
    let cap = usize::from(
        area.height
            .saturating_sub(2),
    )
    .max(1);
    let (start, end) = visible_window(
        modal
            .target_profiles
            .len(),
        modal.profile_cursor,
        cap,
    );
    let items: Vec<ListItem<'static>> = (start..end)
        .map(|idx| {
            let (_, ref label, checked) = modal.target_profiles[idx];
            let cursor = if modal.list_focus && idx == modal.profile_cursor { "> " } else { "  " };
            let tick = if checked { "[x]" } else { "[ ]" };
            let tick_style = Style::default().fg(if checked { t.ok_bright } else { t.muted });
            let row_style = if modal.list_focus && idx == modal.profile_cursor
            {
                Style::default()
                    .bg(t.highlight_bg)
                    .add_modifier(Modifier::BOLD)
            }
            else
            {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled(cursor, Style::default().fg(t.accent_bright)),
                Span::styled(tick, tick_style),
                Span::raw(" "),
                Span::styled(label.clone(), Style::default().fg(t.text)),
            ]))
            .style(row_style)
        })
        .collect();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_col))
        .title(Span::styled(title, Style::default().fg(border_col)));
    frame.render_widget(List::new(items).block(block), area);
}

/// Renders [`PromptModal`] cleanly centered over the active screen.
pub fn draw_prompt_modal(frame: &mut Frame, modal: &PromptModal, t: &Theme)
{
    let (popup, rows, hint) = prompt_modal_layout_with_count(
        frame.area(),
        modal.kind,
        modal
            .target_profiles
            .len(),
    );
    let (title, prompt, border_col) = match modal.kind
    {
        PromptKind::BlacklistDomain => (
            " Blacklist Domain (Never Desync) ",
            "Enter domain to exclude via hostlist_exclude_domains (e.g. bank.com):",
            t.warn,
        ),
        PromptKind::AddAutoHostlist => (
            " Add Domain to Auto Hostlist ",
            "Enter blocked domain to append into configured autohostlist.txt:",
            t.accent_bright,
        ),
        PromptKind::AddTargetedDomain => (
            if modal.remove_from_blacklist
            {
                " Move Domain to Target Profiles "
            }
            else
            {
                " Add Domain to Scanned Profiles "
            },
            "Enter domain and check one or more [[profiles]] entries to intercept:",
            t.accent_bright,
        ),
        PromptKind::LaunchWebUi => (
            " Launch Web Control UI ",
            "Expose mobile/browser UI with a fresh pairing passcode on port 8787:",
            t.info,
        ),
    };

    draw_popup_chrome(frame, popup, title, border_col, t);

    frame.render_widget(
        Paragraph::new(Span::styled(prompt, Style::default().fg(t.text))).wrap(Wrap { trim: true }),
        rows[0],
    );
    if modal.kind == PromptKind::LaunchWebUi
    {
        let center_widget = Paragraph::new(Line::from(vec![
            Span::styled("Mode: ", Style::default().fg(t.muted)),
            Span::styled(
                "[Enter] LAN / Phone ",
                Style::default()
                    .fg(t.ok)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("or ", Style::default().fg(t.muted)),
            Span::styled(
                "[l] Localhost only",
                Style::default()
                    .fg(t.accent_bright)
                    .add_modifier(Modifier::BOLD),
            ),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(t.accent))
                .title(Span::styled(" Bind Interface ", Style::default().fg(t.info))),
        );
        frame.render_widget(center_widget, rows[1]);
    }
    else
    {
        let domain_border = if modal.list_focus { t.frame } else { t.accent };
        let cursor_pos = if modal.list_focus
        {
            modal
                .input
                .len()
        }
        else
        {
            modal.cursor
        };
        draw_cursor_input_box(
            frame,
            rows[1],
            " Domain ",
            domain_border,
            modal
                .input
                .as_str(),
            cursor_pos,
            t,
        );
        if modal.kind == PromptKind::AddTargetedDomain
        {
            draw_target_profile_list(frame, rows[2], modal, t);
        }
    }

    if let Some(err) = &modal.error
    {
        frame.render_widget(
            Paragraph::new(Span::styled(err.as_str(), Style::default().fg(t.err_bright))),
            rows[3],
        );
    }
    frame.render_widget(
        Paragraph::new(Line::from(styled_key_hints(hint, t))).wrap(Wrap { trim: true }),
        rows[4],
    );
}
