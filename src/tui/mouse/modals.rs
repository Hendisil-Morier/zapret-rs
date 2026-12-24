//! Mouse click, button chip, outside-dismiss, and wheel scroll handlers for floating TUI modals.

/// Synthetic keyboard events reused to trigger canonical modal submit/cancel state transitions.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
/// `ratatui` coordinates and box bounds matching centered modal renderers.
use ratatui::layout::{Position, Rect};

/// Interactive Tab 5 Install/Uninstall checklist modal layout bounds and footer chips.
use crate::tui::install::modal_ui::install_modal_layout;
/// Shared Keybinds `[?]` modal geometry and footer close chip string.
use crate::tui::keybinds::help::keybinds_modal_layout;
/// Centered `AuthModal` bounds, row splits, and footer chip hint copy.
use crate::tui::modals::auth::{ModalPurpose, auth_modal_layout};
/// Centered `PromptModal` bounds, row splits, and footer chip hint copy.
use crate::tui::modals::prompt::{PromptKind, prompt_modal_layout_with_count};
/// Substring hit-matcher shared across modal and footer chip regions.
use crate::tui::mouse::core::hit_substring;
/// Top-level TUI state updated by modal clicks or wheel scrolls.
use crate::tui::state::AppState;
/// Shared `PacketDetailModal` / `FinderResultDetailModal` geometry helper.
use crate::tui::theme::detail_modal_layout;
/// Active tab and dispatched side-effect actions.
use crate::tui::types::{ActiveTab, AppAction};

/// Returns `true` when `rel` falls within a chip starting at `key_prefix` up to two spaces or end.
fn hit_chip_prefix(rel: usize, line: &str, key_prefix: &str) -> bool
{
    let Some(byte_idx) = line.find(key_prefix)
    else
    {
        return false;
    };
    let start = line[..byte_idx]
        .chars()
        .count();
    let tail = &line[byte_idx..];
    let chip_bytes = tail
        .find("  ")
        .unwrap_or(tail.len());
    let len = tail[..chip_bytes]
        .chars()
        .count();
    rel >= start && rel < start + len
}

/// Dispatches a synthetic modal key event through `AppState::handle_key`.
fn trigger_modal_key(state: &mut AppState, code: KeyCode) -> AppAction
{
    state.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
}

/// Matches clicked footer chips in order and triggers the mapped synthetic modal key.
fn dispatch_footer_chips(state: &mut AppState, pos: Position, row: Rect, hint: &str) -> AppAction
{
    if pos.y != row.y || !row.contains(pos)
    {
        return AppAction::None;
    }
    let rel = usize::from(pos.x - row.x);
    for &(prefix, code) in &[
        ("[Space]", KeyCode::Char(' ')),
        ("[Tab]", KeyCode::Tab),
        ("[Enter]", KeyCode::Enter),
        ("[k]", KeyCode::Char('k')),
        ("[l]", KeyCode::Char('l')),
        ("[Esc]", KeyCode::Esc),
    ]
    {
        if hit_chip_prefix(rel, hint, prefix)
        {
            return trigger_modal_key(state, code);
        }
    }
    AppAction::None
}

/// Handles left clicks on [`AuthModal`] footer action chips, checklist rows, password box, and dismissal.
fn handle_auth_modal_mouse(state: &mut AppState, pos: Position, area: Rect) -> AppAction
{
    let Some(modal) = state
        .modal
        .as_ref()
    else
    {
        return AppAction::None;
    };
    let purpose = modal.purpose;
    if matches!(purpose, ModalPurpose::InstallHost | ModalPurpose::UninstallHost)
        && !modal
            .options
            .is_empty()
    {
        let (popup, rows, hint) = install_modal_layout(
            area,
            modal
                .options
                .len(),
            purpose,
            modal.needs_password,
        );
        if !popup.contains(pos)
        {
            return trigger_modal_key(state, KeyCode::Esc);
        }
        let first_opt_y = rows[1].y + 1;
        let last_opt_y = rows[1]
            .bottom()
            .saturating_sub(1);
        if rows[1].contains(pos) && pos.y >= first_opt_y && pos.y < last_opt_y
        {
            state.toggle_host_modal_option(purpose, Some(usize::from(pos.y - first_opt_y)));
            return AppAction::None;
        }
        if rows[3].contains(pos)
            && let Some(m) = state
                .modal
                .as_mut()
            && m.needs_password
        {
            m.checklist_focus = false;
            return AppAction::None;
        }
        return dispatch_footer_chips(state, pos, rows[5], hint);
    }
    let (popup, rows, _, hint) = auth_modal_layout(area, purpose);
    if !popup.contains(pos)
    {
        trigger_modal_key(state, KeyCode::Esc)
    }
    else
    {
        dispatch_footer_chips(state, pos, rows[4], hint)
    }
}

/// Handles left clicks on [`PromptModal`] chips, Web UI mode toggles, target profile rows, and dismissal.
fn handle_prompt_modal_mouse(state: &mut AppState, pos: Position, area: Rect) -> AppAction
{
    let Some((kind, target_count)) = state
        .prompt_modal
        .as_ref()
        .map(|p| {
            (
                p.kind,
                p.target_profiles
                    .len(),
            )
        })
    else
    {
        return AppAction::None;
    };
    let (popup, rows, hint) = prompt_modal_layout_with_count(area, kind, target_count);
    if !popup.contains(pos)
    {
        return trigger_modal_key(state, KeyCode::Esc);
    }
    if kind == PromptKind::LaunchWebUi && pos.y == rows[1].y + 1 && rows[1].contains(pos)
    {
        let rel = usize::from(
            pos.x
                .saturating_sub(rows[1].x + 1),
        );
        let box_line = "Mode: [Enter] LAN / Phone or [l] Localhost only";
        if hit_substring(rel, 0, box_line, "[Enter] LAN / Phone")
        {
            return trigger_modal_key(state, KeyCode::Enter);
        }
        if hit_substring(rel, 0, box_line, "[l] Localhost only")
        {
            return trigger_modal_key(state, KeyCode::Char('l'));
        }
    }
    if kind == PromptKind::AddTargetedDomain
        && let Some(prompt) = state
            .prompt_modal
            .as_mut()
    {
        if rows[1].contains(pos)
        {
            prompt.list_focus = false;
            return AppAction::None;
        }
        let first_y = rows[2].y + 1;
        let last_y = rows[2]
            .bottom()
            .saturating_sub(1);
        if rows[2].contains(pos) && pos.y >= first_y && pos.y < last_y
        {
            let cap = usize::from(
                rows[2]
                    .height
                    .saturating_sub(2),
            )
            .max(1);
            prompt.toggle_profile_at_visible_row(usize::from(pos.y - first_y), cap);
            return AppAction::None;
        }
    }
    dispatch_footer_chips(state, pos, rows[4], hint)
}

/// Handles clicks outside or on the Close chip of centered detail modals (`Tab 1` / `Tab 2`).
fn detail_modal_should_close(pos: Position, area: Rect) -> bool
{
    let (popup, rows) = detail_modal_layout(area);
    !popup.contains(pos) || (pos.y == rows[2].y && rows[2].contains(pos) && pos.x < rows[2].x + 25)
}

/// Intercepts clicks and wheel events when any centered modal or detail popup is visible.
pub(super) fn handle_modal_mouse(
    state: &mut AppState,
    pos: Position,
    is_left: bool,
    scroll_dir: Option<isize>,
    area: Rect,
) -> Option<AppAction>
{
    if state
        .modal
        .is_some()
    {
        return Some(if is_left { handle_auth_modal_mouse(state, pos, area) } else { AppAction::None });
    }
    if state
        .prompt_modal
        .is_some()
    {
        return Some(if is_left { handle_prompt_modal_mouse(state, pos, area) } else { AppAction::None });
    }
    if state.help_open
    {
        if let Some(dir) = scroll_dir
        {
            state.step_help_scroll(dir);
        }
        else if is_left
        {
            let (popup, chunks, _) = keybinds_modal_layout(area, state);
            if !popup.contains(pos) || (pos.y == chunks[1].y && chunks[1].contains(pos))
            {
                state.help_open = false;
                state.help_scroll = 0;
                state.reset_hint();
            }
        }
        return Some(AppAction::None);
    }
    if state.tab == ActiveTab::Run
        && state
            .inspector
            .detail_open
    {
        if let Some(dir) = scroll_dir
        {
            state
                .inspector
                .step_detail_scroll(dir);
        }
        else if is_left && detail_modal_should_close(pos, area)
        {
            state
                .inspector
                .detail_open = false;
            state
                .inspector
                .detail_scroll = 0;
            state.status_banner = "Closed packet detail.".to_owned();
        }
        return Some(AppAction::None);
    }
    if state.tab == ActiveTab::Finder
        && state
            .finder
            .result_detail_open
    {
        if let Some(dir) = scroll_dir
        {
            let cur = state
                .finder
                .result_detail_scroll;
            state
                .finder
                .result_detail_scroll = if dir < 0 { cur.saturating_sub(1) } else { cur.saturating_add(1) };
        }
        else if is_left && detail_modal_should_close(pos, area)
        {
            state
                .finder
                .result_detail_open = false;
            state.status_banner = "Closed result detail.".to_owned();
        }
        return Some(AppAction::None);
    }
    None
}
