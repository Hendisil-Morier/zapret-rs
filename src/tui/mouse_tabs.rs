//! Per-tab mouse click and wheel handlers shared with the top-level TUI mouse router.

/// Exact `Layout` geometry and position types aligned with `ratatui` renderers.
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};

/// Shared hit-testing, row selection, and wheel-scrolling helpers from the top-level mouse module.
use crate::tui::mouse::{click_windowed_row, hit_substring, scroll_log_n, scroll_pane_n};
/// Shared Tab 2 vertical pane splitter aligned with `draw_run_tab`.
use crate::tui::render_run::split_run_tab_rows;
/// Application state mutated on click or wheel scroll.
use crate::tui::state::AppState;
/// Navigation, action, focus, selection, and window helpers reused by mouse handlers.
use crate::tui::types::{AppAction, ConfigFocus, FinderField, FinderFocus, RunFocus, step_selection};

/// Handles left clicks and wheel scrolling across Tab 1 (`Setup`, `Results`, and `Live Scan Log`).
pub(super) fn handle_finder_mouse(
    state: &mut AppState,
    pos: Position,
    is_left: bool,
    scroll_dir: Option<isize>,
    body: Rect,
)
{
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(body);

    if cols[0].contains(pos)
    {
        state
            .focus
            .finder = FinderFocus::Setup;
        if let Some(dir) = scroll_dir
        {
            if !state
                .finder
                .editing_text
            {
                state.step_finder_setup_focus(dir > 0);
            }
            return;
        }
        if is_left && pos.y > cols[0].y && pos.y + 1 < cols[0].bottom()
        {
            let row = usize::from(pos.y - (cols[0].y + 1));
            if let Some(&field) = FinderField::ALL.get(row)
            {
                let already_focused = state
                    .finder
                    .focus_idx
                    == row;
                state
                    .finder
                    .focus_idx = row;
                state
                    .finder
                    .text_scroll = 0;
                if field.is_text()
                {
                    if already_focused
                    {
                        state.activate_focused_finder_field();
                    }
                    else
                    {
                        state
                            .finder
                            .editing_text = false;
                        state.reset_hint();
                    }
                }
                else
                {
                    state
                        .finder
                        .editing_text = false;
                    state.activate_focused_finder_field();
                }
            }
            else
            {
                state
                    .finder
                    .editing_text = false;
            }
        }
        return;
    }

    state
        .finder
        .editing_text = false;
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Percentage(52), Constraint::Min(5)])
        .split(cols[1]);

    if right[1].contains(pos)
    {
        let was_focused = state
            .focus
            .finder
            == FinderFocus::Results;
        state
            .focus
            .finder = FinderFocus::Results;
        state.reset_hint();
        if let Some(dir) = scroll_dir
        {
            state
                .focus
                .finder_results_sel = step_selection(
                state
                    .focus
                    .finder_results_sel,
                state
                    .finder
                    .targets
                    .len(),
                dir,
            );
        }
        else if is_left
        {
            let len = state
                .finder
                .targets
                .len();
            if click_windowed_row(
                pos.y,
                right[1],
                2,
                len,
                &mut state
                    .focus
                    .finder_results_sel,
            ) && was_focused
            {
                state
                    .finder
                    .result_detail_open = true;
                state
                    .finder
                    .result_detail_scroll = 0;
                state.status_banner = "Viewing result detail (click or Esc to close).".to_owned();
            }
        }
    }
    else if right[2].contains(pos)
    {
        state
            .focus
            .finder = FinderFocus::Log;
        state.reset_hint();
        if let Some(dir) = scroll_dir
        {
            scroll_log_n(
                &mut state
                    .focus
                    .finder_log_scroll,
                state
                    .finder
                    .logs
                    .len(),
                dir,
                3,
            );
        }
    }
}

/// Handles Web UI clicks, packet selection, detail toggle, and log scrolling on Tab 2 (`Run nfqws2`).
pub(super) fn handle_run_mouse(
    state: &mut AppState,
    pos: Position,
    is_left: bool,
    scroll_dir: Option<isize>,
    body: Rect,
) -> AppAction
{
    let rows = split_run_tab_rows(state, body);

    if is_left
        && rows[0].contains(pos)
        && pos.y == rows[0].y + 5
        && let Some((url, _)) = &state.web_status
    {
        let rel = usize::from(
            pos.x
                .saturating_sub(rows[0].x + 1),
        );
        let url_end = 16 + url.len();
        if rel >= 16 && rel < url_end
        {
            return AppAction::OpenWebUi;
        }
        if let Some((_, passcode)) = &state.web_status
        {
            let g = &state
                .keybinds
                .global;
            let open_chip = format!(
                "[{}] Open",
                g.open_web_ui
                    .primary_label()
            );
            let copy_chip = format!(
                "[{}] Copy",
                g.copy_web_passcode
                    .primary_label()
            );
            let stop_chip = format!(
                "[{}] Stop",
                g.web_ui
                    .primary_label()
            );
            let line =
                format!("Web UI        : {url}  passcode: {passcode}  {open_chip}  {copy_chip}  {stop_chip}");
            if hit_substring(rel, 0, &line, &open_chip)
            {
                return AppAction::OpenWebUi;
            }
            if hit_substring(rel, 0, &line, &stop_chip)
            {
                return AppAction::StopWebUi;
            }
        }
        return AppAction::CopyWebPasscode;
    }

    if rows[2].contains(pos)
    {
        let was_focused = state
            .focus
            .run
            == RunFocus::Inspector;
        state
            .focus
            .run = RunFocus::Inspector;
        let visible_len = state
            .inspector
            .visible_packets()
            .len();
        if let Some(dir) = scroll_dir
        {
            state
                .inspector
                .selected = step_selection(
                state
                    .inspector
                    .selected,
                visible_len,
                dir,
            );
            return AppAction::None;
        }
        if is_left
            && click_windowed_row(
                pos.y,
                rows[2],
                2,
                visible_len,
                &mut state
                    .inspector
                    .selected,
            )
            && was_focused
        {
            state
                .inspector
                .detail_open = true;
            state.status_banner = "Viewing packet detail (click or Esc to close).".to_owned();
        }
    }
    else if rows[3].contains(pos)
    {
        state
            .focus
            .run = RunFocus::Log;
        if let Some(dir) = scroll_dir
        {
            scroll_log_n(
                &mut state
                    .focus
                    .run_log_scroll,
                state
                    .run
                    .logs
                    .len(),
                dir,
                3,
            );
        }
    }
    AppAction::None
}

/// Focuses and scrolls `nfqws2.toml` or `nftables` panes on Tab 3 within rendered line bounds.
pub(super) fn handle_config_mouse(
    state: &mut AppState,
    pos: Position,
    _is_left: bool,
    scroll_dir: Option<isize>,
    body: Rect,
)
{
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(body);

    if cols[0].contains(pos)
    {
        state
            .focus
            .config = ConfigFocus::Toml;
        if let Some(dir) = scroll_dir
        {
            let total_lines = if state
                .config
                .active_toml
                .is_empty()
            {
                2
            }
            else
            {
                state
                    .config
                    .active_toml
                    .lines()
                    .count()
                    .max(1)
            };
            let view_h = usize::from(
                cols[0]
                    .height
                    .saturating_sub(2),
            )
            .max(1);
            let max_scroll = u16::try_from(total_lines.saturating_sub(view_h)).unwrap_or(u16::MAX);
            scroll_pane_n(
                &mut state
                    .config
                    .toml_scroll,
                max_scroll,
                dir,
                3,
            );
        }
    }
    else if cols[1].contains(pos)
    {
        state
            .focus
            .config = ConfigFocus::Nft;
        if let Some(dir) = scroll_dir
        {
            let (_, script) = state.filter_preview();
            let inner_w = usize::from(
                cols[1]
                    .width
                    .saturating_sub(2),
            )
            .max(1);
            let visual_lines: usize = script
                .lines()
                .map(|l| {
                    l.chars()
                        .count()
                        .max(1)
                        .div_ceil(inner_w)
                })
                .sum();
            let view_h = usize::from(
                cols[1]
                    .height
                    .saturating_sub(2),
            )
            .max(1);
            let max_scroll = u16::try_from(visual_lines.saturating_sub(view_h)).unwrap_or(u16::MAX);
            scroll_pane_n(
                &mut state
                    .focus
                    .nft_scroll,
                max_scroll,
                dir,
                3,
            );
        }
    }
}

/// Selects rows by click or scroll wheel inside Tab 4's Speed Comparison table.
pub(super) fn handle_speed_mouse(
    state: &mut AppState,
    pos: Position,
    is_left: bool,
    scroll_dir: Option<isize>,
    body: Rect,
)
{
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(6)])
        .split(body);
    if !rows[1].contains(pos)
        || state
            .speed
            .rows
            .is_empty()
    {
        return;
    }
    if let Some(dir) = scroll_dir
    {
        state
            .speed
            .move_selection(dir);
    }
    else if is_left
    {
        let len = state
            .speed
            .rows
            .len();
        click_windowed_row(
            pos.y,
            rows[1],
            2,
            len,
            &mut state
                .speed
                .selected,
        );
    }
}
