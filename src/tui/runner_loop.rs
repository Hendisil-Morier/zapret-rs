//! Live TUI frame loop helpers: background worker ticking, input batch draining, and idle-draw gating.

/// Event poll tick interval and clock reads for Tab 1 focus-dwell help popups.
use std::time::{Duration, Instant};

/// `crossterm` event polling, mouse clicks/scrolls, and keyboard press matching.
use crossterm::event::{self, Event, KeyEventKind, MouseButton, MouseEventKind};
/// Terminal frame geometry passed to mouse hit-testing.
use ratatui::layout::Rect;

/// Deferred scan start and per-tick Strategy Finder polling helpers.
use crate::tui::actions::{PendingScanStart, poll_active_scan, poll_pending_scan};
/// Bracketed/`Ctrl+v` clipboard paste handler invoked for `Event::Paste`.
use crate::tui::clipboard_context::apply_paste_to_state;
/// Stop-then-start daemon restart job and its per-tick driver.
use crate::tui::daemon_cycle::{DaemonCycle, poll_daemon_cycle};
/// Mouse click and scroll wheel handler aligned to `ratatui` panel layouts.
use crate::tui::mouse::handle_mouse_event;
/// Keyboard action executor handling daemon, scan, config, and modal triggers.
use crate::tui::runner::handle_tui_key_action;
/// Terminal alternate-screen and raw-mode RAII guard.
use crate::tui::session::TerminalSession;
/// Tab 4 speed comparison job and its per-tick driver.
use crate::tui::speed_runner::{SpeedJob, poll_speed_test};
/// Mutable TUI application state.
use crate::tui::state::AppState;
/// Asynchronous background probe worker for slow Tab 5 (`Status`) checks.
use crate::tui::status_probe::StatusProbeJob;
/// Tab 2 daemon session lifecycle and idle socket polling.
use crate::tui::tab2_session::{Tab2Session, poll_tab2_session};
/// Navigation and mouse/footer action enums.
use crate::tui::types::{ActiveTab, AppAction};
/// Embedded Web UI handle and launch/copy/stop helpers.
use crate::tui::web_actions::{ActiveWebUi, copy_web_passcode, open_web_ui, stop_web_ui};
/// Background strategy scan worker handle.
use crate::tui::workers::ActiveScan;

/// UI refresh / input poll cadence keeping active gauges and counters responsive.
const UI_TICK: Duration = Duration::from_millis(60);

/// Mutable session handles owned by the live TUI event loop across background jobs and modals.
pub(crate) struct TuiSessionHandles
{
    /// Terminal alternate-screen and raw-mode RAII guard.
    pub(crate) session: TerminalSession,
    /// Running Strategy Finder worker handle, if a scan is active.
    pub(crate) active_scan: Option<ActiveScan>,
    /// Deferred scan request waiting for an existing local daemon to exit.
    pub(crate) pending_scan: Option<PendingScanStart>,
    /// Attached local or remote `nfqws2` daemon session on Tab 2.
    pub(crate) tab2_session: Option<Tab2Session>,
    /// In-flight stop/restart daemon cycle state machine.
    pub(crate) cycle: Option<DaemonCycle>,
    /// Background baseline speed check worker handle.
    pub(crate) speed_job: Option<SpeedJob>,
    /// Running embedded web control panel server handle.
    pub(crate) web_ui: Option<ActiveWebUi>,
    /// Asynchronous background Tab 5 status probe handle.
    pub(crate) status_probe: StatusProbeJob,
    /// Frame divider controlling periodic daemon control-socket probes.
    pub(crate) probe_tick: u8,
    /// Frame divider controlling periodic autohostlist refreshes.
    pub(crate) autolist_tick: u8,
    /// Whether exiting the loop should `exec` cleanly after `setcap` succeeded.
    pub(crate) reexec_after_exit: bool,
}

/// Polls active background workers and periodic tab refreshes once per UI tick; returns `true` on state change.
pub(crate) fn tick_tui_workers(state: &mut AppState, rt: &mut TuiSessionHandles) -> bool
{
    let prev_hover = state
        .finder
        .hover
        .open;
    let prev_hint = (
        state
            .hints
            .visible,
        state
            .hints
            .target,
    );
    let prev_sock = state
        .run
        .detected_socket
        .is_some();
    let status_updated = rt
        .status_probe
        .poll(state);
    poll_active_scan(state, &mut rt.active_scan, &mut rt.session);
    poll_tab2_session(
        state,
        &mut rt.tab2_session,
        &mut rt.probe_tick,
        rt.active_scan
            .is_some(),
    );
    poll_pending_scan(&mut rt.pending_scan, state, &mut rt.active_scan, &rt.tab2_session);
    let mut autolist_changed = false;
    if state.tab == ActiveTab::Hostlist
    {
        rt.autolist_tick = rt
            .autolist_tick
            .wrapping_add(1);
        if rt
            .autolist_tick
            .is_multiple_of(16)
        {
            state.refresh_autohostlist();
            autolist_changed = true;
        }
    }
    poll_daemon_cycle(&mut rt.cycle, state, &mut rt.tab2_session);
    poll_speed_test(&mut rt.speed_job, state, &mut rt.tab2_session);
    state.poll_finder_hover(Instant::now());
    state.poll_hint(Instant::now());
    status_updated
        || autolist_changed
        || prev_hover
            != state
                .finder
                .hover
                .open
        || prev_hint
            != (
                state
                    .hints
                    .visible,
                state
                    .hints
                    .target,
            )
        || prev_sock
            != state
                .run
                .detected_socket
                .is_some()
}

/// Returns `true` when background workers or hover timers require periodic UI redraws.
pub(crate) fn has_active_background_work(state: &AppState, rt: &TuiSessionHandles) -> bool
{
    rt.active_scan
        .is_some()
        || rt
            .pending_scan
            .is_some()
        || rt
            .tab2_session
            .is_some()
        || rt
            .cycle
            .is_some()
        || rt
            .speed_job
            .is_some()
        || rt
            .status_probe
            .is_running()
        || state.tab == ActiveTab::Hostlist
        || (state
            .finder
            .hover
            .since
            .is_some()
            && !state
                .finder
                .hover
                .open)
}

/// Dispatches one terminal event and returns `(quit_requested, redraw_needed)`.
fn dispatch_tui_event(ev: Event, state: &mut AppState, rt: &mut TuiSessionHandles) -> (bool, bool)
{
    match ev
    {
        Event::Mouse(mouse)
            if matches!(
                mouse.kind,
                MouseEventKind::Down(MouseButton::Left)
                    | MouseEventKind::ScrollUp
                    | MouseEventKind::ScrollDown
            ) =>
        {
            if let Ok(sz) = rt
                .session
                .terminal
                .size()
            {
                match handle_mouse_event(state, mouse, Rect::new(0, 0, sz.width, sz.height))
                {
                    AppAction::OpenWebUi => open_web_ui(state),
                    AppAction::CopyWebPasscode => copy_web_passcode(state),
                    AppAction::StopWebUi => stop_web_ui(state, &mut rt.web_ui),
                    _ =>
                    {}
                }
            }
            (false, true)
        }
        Event::Key(key) if key.kind == KeyEventKind::Press =>
        {
            let action = state.handle_key(key);
            (handle_tui_key_action(action, state, rt), true)
        }
        Event::Paste(text) =>
        {
            let _ = apply_paste_to_state(state, &text);
            (false, true)
        }
        Event::Resize(_, _) => (false, true),
        Event::Mouse(_) | Event::Key(_) | Event::FocusGained | Event::FocusLost => (false, false),
    }
}

/// Polls up to `UI_TICK` and drains up to `64` queued input events before returning `(quit, redraw_needed)`.
pub(crate) fn drain_tui_events(
    state: &mut AppState,
    rt: &mut TuiSessionHandles,
) -> Result<(bool, bool), String>
{
    if !event::poll(UI_TICK).map_err(|err| format!("event poll failed: {err}"))?
    {
        return Ok((false, false));
    }
    let mut redraw = false;
    for _ in 0..64
    {
        let ev = event::read().map_err(|err| format!("event read failed: {err}"))?;
        let (quit, changed) = dispatch_tui_event(ev, state, rt);
        redraw |= changed;
        if quit || !event::poll(Duration::ZERO).map_err(|err| format!("event poll failed: {err}"))?
        {
            return Ok((quit, redraw));
        }
    }
    Ok((false, redraw))
}
