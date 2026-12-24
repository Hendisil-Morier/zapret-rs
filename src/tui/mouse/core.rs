//! Mouse click and scroll wheel hit-testing aligned to the `ratatui` panel layouts.

/// Mouse event primitives from `crossterm`.
use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
/// Exact same `Layout` engine used by renderers so click targets stay synchronized with visuals.
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};

/// Mouse click handler for floating contextual hint footer chips (`[Hide]`, `[Never]`, `[Mute All]`).
use crate::tui::hints::ui::handle_hint_popup_click;
/// Tab 6 interactive Auto Hostlist / Blacklist row click and scroll handler.
use crate::tui::hostlist::state::handle_hostlist_mouse;
/// Centered modal click, button chip, outside-dismiss, and scroll handler.
use crate::tui::mouse::modals::handle_modal_mouse;
/// Per-tab mouse click and wheel scroll handlers for Tabs 1 through 4.
use crate::tui::mouse::tabs::{
    handle_config_mouse, handle_finder_mouse, handle_run_mouse, handle_speed_mouse,
};
/// Tab 7 interactive Settings (`config.toml`) row click and scroll handler.
use crate::tui::settings::actions::handle_settings_mouse;
/// Application state mutated on click or wheel scroll.
use crate::tui::state::AppState;
/// Tab 5 layout geometry and bottom-border Install/Uninstall action chip builders.
use crate::tui::status::render::{split_status_tab_rows, status_action_chips};
/// Shared two-column layout splitter aligned with Tab 6 and Tab 7 renderers.
use crate::tui::theme::split_banner_and_two_columns;
/// Navigation, action, and visible-window helpers reused by mouse hit-testing.
use crate::tui::types::{ActiveTab, AppAction, step_selection, visible_window};

/// Maps a left click or wheel scroll event at `(mouse.column, mouse.row)` onto `state`.
///
/// Overlays (`modal`, `help_open`, and packet `detail_open`) are respected so background widgets
/// cannot accidentally activate while a modal is visible.
pub fn handle_mouse_event(state: &mut AppState, mouse: MouseEvent, area: Rect) -> AppAction
{
    if area.width == 0 || area.height == 0
    {
        return AppAction::None;
    }
    let pos = Position::new(mouse.column, mouse.row);
    let is_left = matches!(mouse.kind, MouseEventKind::Down(MouseButton::Left));
    let scroll_dir = match mouse.kind
    {
        MouseEventKind::ScrollUp => Some(-1isize),
        MouseEventKind::ScrollDown => Some(1isize),
        _ => None,
    };
    if !is_left && scroll_dir.is_none()
    {
        return AppAction::None;
    }

    if let Some(action) = handle_modal_mouse(state, pos, is_left, scroll_dir, area)
    {
        return action;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(10), Constraint::Length(1)])
        .split(area);

    if is_left && !chunks[1].contains(pos)
    {
        // Let header/footer clicks run before checking body popups.
    }
    else if is_left && let Some(action) = handle_hint_popup_click(state, pos, chunks[1])
    {
        return action;
    }

    if is_left && chunks[0].contains(pos)
    {
        handle_header_click(state, mouse.column, chunks[0]);
        return AppAction::None;
    }
    if is_left && chunks[2].contains(pos)
    {
        return handle_footer_click(state, mouse.column, chunks[2]);
    }
    if !chunks[1].contains(pos)
    {
        return AppAction::None;
    }
    match state.tab
    {
        ActiveTab::Finder => handle_finder_mouse(state, pos, is_left, scroll_dir, chunks[1]),
        ActiveTab::Run => return handle_run_mouse(state, pos, is_left, scroll_dir, chunks[1]),
        ActiveTab::Config => handle_config_mouse(state, pos, is_left, scroll_dir, chunks[1]),
        ActiveTab::Speed => handle_speed_mouse(state, pos, is_left, scroll_dir, chunks[1]),
        ActiveTab::Status => handle_status_mouse(state, pos, is_left, scroll_dir, chunks[1]),
        ActiveTab::Hostlist => handle_hostlist_mouse(state, pos, is_left, scroll_dir, chunks[1]),
        ActiveTab::Settings => handle_settings_mouse(state, pos, is_left, scroll_dir, chunks[1]),
    }
    AppAction::None
}

/// Selects rows or activates `[Install]` / `[Uninstall]` border chips inside Tab 5 (`Status`).
fn handle_status_mouse(
    state: &mut AppState,
    pos: Position,
    is_left: bool,
    scroll_dir: Option<isize>,
    body: Rect,
)
{
    let rows = split_status_tab_rows(body);
    if is_left
        && pos.y
            == rows[1]
                .bottom()
                .saturating_sub(1)
        && rows[1].contains(pos)
    {
        let rel = usize::from(
            pos.x
                .saturating_sub(rows[1].x + 1),
        );
        let (bar, install_chip, uninstall_chip) = status_action_chips(state);
        if hit_substring(rel, 0, &bar, &install_chip)
        {
            state.open_install_modal();
            return;
        }
        if hit_substring(rel, 0, &bar, &uninstall_chip)
        {
            state.open_uninstall_modal();
            return;
        }
    }
    if !rows[0].contains(pos)
        || state
            .status
            .checks
            .is_empty()
    {
        return;
    }
    if let Some(dir) = scroll_dir
    {
        state
            .status
            .selected = step_selection(
            state
                .status
                .selected,
            state
                .status
                .checks
                .len(),
            dir,
        );
    }
    else if is_left
    {
        let len = state
            .status
            .checks
            .len();
        click_windowed_row(
            pos.y,
            rows[0],
            2,
            len,
            &mut state
                .status
                .selected,
        );
    }
}

/// Switches tabs when clicking inside the top-left `Tabs` bar.
fn handle_header_click(state: &mut AppState, col: u16, header_area: Rect)
{
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(40),
            Constraint::Length(ActiveTab::header_status_width(header_area.width)),
        ])
        .split(header_area);
    let tabs_box = cols[0];
    if col <= tabs_box.x || col + 1 >= tabs_box.right()
    {
        return;
    }
    let compact = ActiveTab::use_compact_labels(tabs_box.width);
    let mut x = tabs_box.x + 1;
    for spec in &ActiveTab::SPECS
    {
        let width = spec.hit_width(compact);
        if col >= x && col < x + width
        {
            state.switch_tab(spec.tab);
            return;
        }
        x = x.saturating_add(width + 1);
    }
}

/// Matches a click within a substring region of `haystack` starting at `base_offset`,
/// measuring character columns rather than UTF-8 byte offsets.
pub(crate) fn hit_substring(rel: usize, base: usize, haystack: &str, needle: &str) -> bool
{
    let Some(byte_idx) = haystack.find(needle)
    else
    {
        return false;
    };
    let start_col = base
        + haystack[..byte_idx]
            .chars()
            .count();
    let needle_cols = needle
        .chars()
        .count();
    rel >= start_col && rel < start_col + needle_cols
}

/// Handles clicks on `[?] Keys` and active Web UI link/copy chips in the footer.
fn handle_footer_click(state: &mut AppState, col: u16, footer_area: Rect) -> AppAction
{
    let rel = usize::from(col.saturating_sub(footer_area.x));
    let g = &state
        .keybinds
        .global;
    let help_chip = format!(
        "[{}] Keys",
        g.help
            .primary_label()
    );
    let help_start = 1usize;
    let help_end = help_start + help_chip.len();
    if (help_start..help_end).contains(&rel)
    {
        state.help_open = true;
        state.help_scroll = 0;
        state.reset_hint();
        return AppAction::None;
    }
    let banner_start = help_end + 5;
    if state
        .web_status
        .is_some()
        && state
            .status_banner
            .starts_with("Web UI:")
        && rel >= banner_start
    {
        let stop_chip = format!(
            "[{}] Stop",
            g.web_ui
                .primary_label()
        );
        let open_chip = format!(
            "[{}] Open",
            g.open_web_ui
                .primary_label()
        );
        if hit_substring(rel, banner_start, &state.status_banner, &stop_chip)
        {
            return AppAction::StopWebUi;
        }
        if let Some((url, _)) = &state.web_status
            && (hit_substring(rel, banner_start, &state.status_banner, url)
                || hit_substring(rel, banner_start, &state.status_banner, &open_chip))
        {
            return AppAction::OpenWebUi;
        }
        return AppAction::CopyWebPasscode;
    }
    AppAction::None
}

/// Maps a left click inside a 1-row-bordered list panel onto `0..len` without scrolling.
///
/// Returns `Some((row, already_selected))` when hitting an active row inside `rect`.
pub(crate) fn select_list_row(
    pos_y: u16,
    rect: Rect,
    len: usize,
    selected: &mut usize,
) -> Option<(usize, bool)>
{
    if pos_y <= rect.y || pos_y + 1 >= rect.bottom()
    {
        return None;
    }
    let row = usize::from(pos_y - (rect.y + 1));
    if row >= len
    {
        return None;
    }
    let already = *selected == row;
    *selected = row;
    Some((row, already))
}

/// Applies `steps` vertical wheel steps to a top-anchored scroll offset bounded by `max_scroll`.
pub(crate) fn scroll_clamped_max(scroll: &mut u16, max_scroll: u16, dir: isize, steps: u16)
{
    let next = if dir < 0 { scroll.saturating_sub(steps) } else { scroll.saturating_add(steps) };
    *scroll = next.min(max_scroll);
}

/// Applies `steps` vertical wheel steps to a bottom-anchored log scroll offset (`0` = live tail).
pub(super) fn scroll_log_n(scroll: &mut u16, len: usize, dir: isize, steps: u16)
{
    let cap = u16::try_from(len.saturating_sub(1)).unwrap_or(u16::MAX);
    *scroll = if dir < 0
    {
        scroll
            .saturating_add(steps)
            .min(cap)
    }
    else
    {
        scroll.saturating_sub(steps)
    };
}

/// Maps a list/table body click at `pos_y` through `visible_window` (`header_rows` top rows skipped).
///
/// Returns `true` when the click hit the already-selected row (enabling second-click detail inspection).
pub(crate) fn click_windowed_row(
    pos_y: u16,
    rect: Rect,
    header_rows: u16,
    len: usize,
    selected: &mut usize,
) -> bool
{
    if len == 0 || pos_y < rect.y + header_rows || pos_y + 1 >= rect.bottom()
    {
        return false;
    }
    let capacity = usize::from(
        rect.height
            .saturating_sub(header_rows + 1),
    )
    .max(1);
    let clamped = (*selected).min(len - 1);
    let (start, end) = visible_window(len, clamped, capacity);
    let idx = start + usize::from(pos_y - (rect.y + header_rows));
    if idx < end
    {
        let already = idx == clamped;
        *selected = idx;
        return already;
    }
    false
}

/// Splits a 3-row header + two-column body layout (`[left_pct, right_pct]`) matching Tab 6/7 panes.
pub(crate) fn split_header_and_columns(body: Rect, left_pct: u16, right_pct: u16) -> [Rect; 2]
{
    split_banner_and_two_columns(body, left_pct, right_pct).1
}
