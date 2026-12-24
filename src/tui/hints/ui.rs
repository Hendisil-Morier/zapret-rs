//! Edge-aware floating contextual hint overlay renderer and synchronized mouse chip layout.

/// `ratatui` frame, layout geometry, styling, text spans, and bordered panel widgets.
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Position, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Clear, Paragraph, Wrap},
};

/// Active focus suppression check, anchor geometry resolver, and live preflight notes.
use crate::tui::hints::context::{hint_live_note, is_hint_suppressed, resolve_hint_context};
/// Active keybinding placeholder expander for rendered hint body copy.
use crate::tui::hints::resolve_key_placeholders;
/// Mouse substring matcher shared with footer chip click detection.
use crate::tui::mouse::core::hit_substring;
/// Top-level mutable TUI application state read by renderer and updated on popup chip clicks.
use crate::tui::state::AppState;
/// Shared panel border builder and `[key]` chip highlighter.
use crate::tui::theme::{panel_block, styled_key_hints_owned};
/// Action dispatched when permanent opt-out `[Never]` or `[Mute All]` chips are clicked.
use crate::tui::types::AppAction;

/// Fixed mute-all action chip displayed in the popup footer alongside Hide and Never chips.
const MUTE_ALL_CHIP: &str = "[Mute All]";

/// Computed screen coordinates and clickable action labels for an open hint popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HintPopupLayout
{
    /// Outer bordered popup bounding rectangle clamped inside the tab body area.
    pub popup: Rect,
    /// Single-line footer row inside the popup containing `[Hide]`, `[Never]`, and `[Mute All]`.
    pub footer_row: Rect,
    /// Rendered footer hint strip passed to `styled_key_hints_owned`.
    pub footer_text: String,
    /// Exact clickable substring for session dismissal (for example `"[Esc] Hide"`).
    pub hide_chip: String,
    /// Exact clickable substring for permanent per-field dismissal (for example `"[D] Never"`).
    pub never_chip: String,
    /// Resolved title displayed on the popup border.
    pub title: String,
    /// Expanded body copy rendered inside the popup body area.
    pub body: String,
    /// Optional single-line live state or preflight status footer above action chips.
    pub live_note: Option<String>,
}

/// Counts wrapped display lines inside `width` columns for sizing hint popups tightly.
pub(crate) fn wrapped_line_count(text: &str, width: usize) -> u16
{
    let max_w = width.max(1);
    let mut lines = 1usize;
    let mut col = 0usize;
    for word in text.split_whitespace()
    {
        let len = word
            .chars()
            .count();
        if col == 0
        {
            col = len;
        }
        else if col + 1 + len <= max_w
        {
            col += 1 + len;
        }
        else
        {
            lines += 1;
            col = len;
        }
    }
    u16::try_from(lines).unwrap_or(u16::MAX)
}

/// Places a `w x h` popup beside, below, or above `anchor` clamped safely within `bounds`.
pub(crate) fn place_popup_near_anchor(bounds: Rect, anchor: Rect, w: u16, h: u16) -> Rect
{
    let right_space = bounds
        .right()
        .saturating_sub(anchor.right() + 1);
    let left_space = anchor
        .x
        .saturating_sub(bounds.x + 1);
    let below_space = bounds
        .bottom()
        .saturating_sub(anchor.bottom());
    let above_space = anchor
        .y
        .saturating_sub(bounds.y);

    let (raw_x, raw_y) = if right_space >= w
    {
        (anchor.right() + 1, anchor.y)
    }
    else if left_space >= w
    {
        (
            anchor
                .x
                .saturating_sub(w + 1),
            anchor.y,
        )
    }
    else if below_space >= h
    {
        (anchor.x, anchor.bottom())
    }
    else if above_space >= h
    {
        (
            anchor.x,
            anchor
                .y
                .saturating_sub(h),
        )
    }
    else
    {
        (
            bounds
                .right()
                .saturating_sub(w),
            bounds
                .bottom()
                .saturating_sub(h),
        )
    };

    Rect {
        x: raw_x
            .max(bounds.x)
            .min(
                bounds
                    .right()
                    .saturating_sub(w),
            ),
        y: raw_y
            .max(bounds.y)
            .min(
                bounds
                    .bottom()
                    .saturating_sub(h),
            ),
        width: w.min(bounds.width),
        height: h.min(bounds.height),
    }
}

/// Computes geometry, wrapped height, expanded text, and clickable chip bounds for the active hint.
pub(crate) fn compute_hint_popup_layout(bounds: Rect, state: &AppState) -> Option<HintPopupLayout>
{
    if is_hint_suppressed(state) || bounds.width < 12 || bounds.height < 5
    {
        return None;
    }
    let (id, entry) = state
        .hints
        .active_entry()?;
    let body = resolve_key_placeholders(&entry.body, &state.keybinds).into_owned();
    let live_note = hint_live_note(state, id);

    let hide_chip = "[Esc] Hide".to_owned();
    let never_chip = format!(
        "[{}] Never",
        state
            .keybinds
            .global
            .dismiss_hint_forever
            .primary_label()
    );
    let footer_text = format!("{hide_chip}  {never_chip}  {MUTE_ALL_CHIP}");

    let (_, anchor) = resolve_hint_context(state, bounds)?;
    let desired_w = footer_text
        .chars()
        .count()
        .clamp(46, 54) as u16
        + 2;
    let w = desired_w
        .min(bounds.width)
        .max(24.min(bounds.width));
    let inner_w = usize::from(w.saturating_sub(2)).max(1);
    let body_lines = wrapped_line_count(&body, inner_w);
    let extra_note_row = u16::from(live_note.is_some());
    let h = (body_lines + extra_note_row + 3)
        .min(bounds.height)
        .max(5.min(bounds.height));

    let popup = place_popup_near_anchor(bounds, anchor, w, h);
    let inner = panel_block(
        format!(" ? {} ", entry.title),
        state
            .theme
            .warn_bright,
        state
            .theme
            .warn_bright,
    )
    .inner(popup);
    let footer_row = Rect {
        x: inner.x,
        y: inner
            .bottom()
            .saturating_sub(1),
        width: inner.width,
        height: 1,
    };

    Some(HintPopupLayout {
        popup,
        footer_row,
        footer_text,
        hide_chip,
        never_chip,
        title: entry
            .title
            .clone(),
        body,
        live_note,
    })
}

/// Renders the contextual hint popup overlay inside `bounds` when active and unsuppressed.
pub(crate) fn draw_hint_popup(frame: &mut Frame, bounds: Rect, state: &AppState)
{
    let Some(layout) = compute_hint_popup_layout(bounds, state)
    else
    {
        return;
    };
    let t = &state.theme;
    frame.render_widget(Clear, layout.popup);

    let block = panel_block(format!(" ? {} ", layout.title), t.warn_bright, t.warn_bright);
    let inner = block.inner(layout.popup);
    frame.render_widget(block, layout.popup);

    let mut constraints = vec![Constraint::Min(1)];
    if layout
        .live_note
        .is_some()
    {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Length(1));
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    frame.render_widget(
        Paragraph::new(Span::styled(layout.body, Style::default().fg(t.text))).wrap(Wrap { trim: true }),
        rows[0],
    );
    if let Some(note) = layout.live_note
    {
        frame.render_widget(Paragraph::new(Span::styled(note, Style::default().fg(t.info))), rows[1]);
    }
    let footer_idx = rows.len() - 1;
    frame.render_widget(
        Paragraph::new(Line::from(styled_key_hints_owned(&layout.footer_text, t))),
        rows[footer_idx],
    );
}

/// Handles left clicks on `[Hide]`, `[Never]`, `[Mute All]`, or the body of an active hint popup.
pub(crate) fn handle_hint_popup_click(state: &mut AppState, pos: Position, bounds: Rect)
-> Option<AppAction>
{
    let layout = compute_hint_popup_layout(bounds, state)?;
    if !layout
        .popup
        .contains(pos)
    {
        return None;
    }
    if pos.y
        == layout
            .footer_row
            .y
        && pos.x
            >= layout
                .footer_row
                .x
        && pos.x
            < layout
                .footer_row
                .right()
    {
        let rel = usize::from(
            pos.x
                - layout
                    .footer_row
                    .x,
        );
        if hit_substring(rel, 0, &layout.footer_text, &layout.hide_chip)
        {
            state.dismiss_hint_for_session();
            return Some(AppAction::None);
        }
        if hit_substring(rel, 0, &layout.footer_text, &layout.never_chip)
        {
            state.dismiss_hint_forever();
            return Some(AppAction::SaveHintsPrefs);
        }
        if hit_substring(rel, 0, &layout.footer_text, MUTE_ALL_CHIP)
        {
            state.mute_all_hints_forever();
            return Some(AppAction::SaveHintsPrefs);
        }
    }
    state.dismiss_hint_for_session();
    Some(AppAction::None)
}
