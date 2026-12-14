//! Top-level `ratatui` event loop, startup bootstrap, and clean teardown/re-exec.

/// `crossterm` terminal alternate screen and raw-mode restoration on restart failure.
use crossterm::{
    execute,
    terminal::{LeaveAlternateScreen, disable_raw_mode},
};
/// Standard stdout/I/O error handling for crossterm event polling.
use std::io;
/// Unix `exec()` extension for seamlessly restarting the TUI after granting file capabilities.
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
/// Path type for optional startup config, control socket, and Lua directory flags.
use std::path::PathBuf;
/// Subprocess execution for seamless post-`setcap` self-restart.
use std::process::Command;

/// Wire control request enum sent to an attached daemon socket.
use crate::control::Request;
/// OS-agnostic privilege checks and automatic `sudo` UID drop at TUI startup.
use crate::runtime::{drop_elevated_root_if_needed, has_packet_capture_privileges};
/// Action executors coordinating scan workers, `sudo` modals, and daemon start/attach.
use crate::tui::actions::{
    ModalSubmitOutcome, begin_scan_stopping_daemon, cancel_active_scan, submit_auth_modal,
    try_start_or_attach,
};
/// Centralized `config.toml` resolver for `[theme]`, `[keybinds.*]`, and startup CLI overrides.
use crate::tui::app_config::{
    StartupConfigRequest, ensure_default_app_config_file, resolve_startup_app_config,
};
/// Surgical `[hints]` persistence helper invoked on permanent hint opt-out.
use crate::tui::app_config_save::save_hints_prefs_only;
/// Context-aware clipboard copy and bracketed/`Ctrl+v` paste handlers.
use crate::tui::clipboard_context::{copy_context_selection, paste_clipboard_into_state};
/// Stop-then-start daemon restart launcher.
use crate::tui::daemon_cycle::begin_restart;
/// Tab 6 Domain Manager deletion, exclude transfer, reload, and debug-toggle helpers.
use crate::tui::hostlist_ops::{
    delete_selected_hostlist_domain, move_selected_hostlist_entry, reload_hostlist_entries,
    toggle_autohostlist_debug,
};
/// Pre-uninstall daemon teardown check stopping active local workers before `WinDivert`/binary removal.
use crate::tui::install_actions::prepare_host_uninstall;
/// Floating modal purpose discriminant checked before uninstalling active host services/binaries.
use crate::tui::modal::ModalPurpose;
/// Remote daemon socket auto-detection helper.
use crate::tui::remote::detect_control_socket;
/// Pure TUI frame renderer.
use crate::tui::render::draw_app;
/// Frame loop helpers for background worker ticking and batched input event draining.
use crate::tui::runner_loop::{
    TuiSessionHandles, drain_tui_events, has_active_background_work, tick_tui_workers,
};
/// Terminal RAII session wrapper and TOML file I/O helpers.
use crate::tui::session::{
    TerminalSession, drop_fw_tui, edit_config_in_editor, reload_toml_from_disk, save_toml_to_disk,
    seed_domains_on_startup,
};
/// Seamless `setcap` restart snapshot serialization and environment marker keys.
use crate::tui::session_reexec::{REEXEC_STATE_ENV, ReexecSnapshot, SEAMLESS_REEXEC_ENV};
/// Tab 7 Settings sparse save, reload, and `$EDITOR` helpers.
use crate::tui::settings_actions::{
    edit_app_config_in_editor, reload_app_config_from_disk, save_app_config_from_settings,
};
/// Tab 4 speed comparison launcher and cancellation helper.
use crate::tui::speed_runner::{begin_speed_test, cancel_speed_test};
/// Mutable TUI application state.
use crate::tui::state::AppState;
/// Asynchronous background probe worker for slow Tab 5 (`Status`) checks.
use crate::tui::status_probe::StatusProbeJob;
/// Tab 2 daemon session lifecycle: active session type, remote IPC control, and local stop helper.
use crate::tui::tab2_session::{
    Tab2Session, attach_to_socket, execute_remote_stop, push_config_to_daemon, stop_local_daemon,
};
/// Navigation, deferred restart action, and UI action enums.
use crate::tui::types::{ActiveTab, AppAction, PostCapsAction};
/// Embedded Web UI server lifecycle, browser launch, and clipboard copy handlers.
use crate::tui::web_actions::{copy_web_passcode, open_web_ui, stop_web_ui, submit_prompt_modal};

/// Startup options passed into [`run_tui`].
#[derive(Debug, Clone, Default)]
pub struct TuiOptions
{
    /// Optional centralized `config.toml` or direct `nfqws2.toml` path (`--config`, auto-detected).
    pub config: Option<PathBuf>,
    /// Optional explicit `nfqws2.toml` path overriding `nfqws2_config` inside `config.toml`.
    pub nfqws2_config: Option<PathBuf>,
    /// Optional explicit directory containing `zapret-lib.lua` and `zapret-antidpi.lua`.
    pub lua_dir: Option<PathBuf>,
    /// Start with manual `nftables` mode enabled (`--no-nft`).
    pub no_nft: bool,
    /// Disable terminal mouse click and scroll-wheel capture (`--no-mouse`).
    pub no_mouse: bool,
    /// Optional explicit daemon Unix control socket path overriding auto-detection.
    pub control_socket: Option<PathBuf>,
    /// Optional theme preset name or path to a TOML theme file (`--theme`).
    pub theme: Option<String>,
}

/// Resolves startup configuration, re-exec snapshot state, and initial capability modals.
fn initialize_tui_state(opts: TuiOptions) -> (AppState, bool, Option<PostCapsAction>)
{
    let _ = drop_elevated_root_if_needed();
    let (resolved, warn) = resolve_startup_app_config(StartupConfigRequest {
        cli_config: opts
            .config
            .as_deref(),
        cli_nfqws2_config: opts
            .nfqws2_config
            .as_deref(),
        cli_lua_dir: opts
            .lua_dir
            .as_deref(),
        cli_no_nft: opts.no_nft,
        cli_no_mouse: opts.no_mouse,
        cli_control_socket: opts
            .control_socket
            .as_deref(),
        cli_theme: opts
            .theme
            .as_deref(),
    });
    let mut state = AppState::from_startup_config(resolved.clone(), warn);
    let (from_reexec, pending_action) = ReexecSnapshot::restore_from_env(&mut state);
    if !from_reexec
    {
        if let Some(create_warn) = ensure_default_app_config_file(
            &resolved,
            &state
                .finder
                .lua_dir_input,
        )
        {
            state.status_banner = create_warn;
        }
        seed_domains_on_startup(&mut state);
    }
    state
        .run
        .detected_socket = detect_control_socket(
        state
            .run
            .control_socket_override
            .as_deref(),
    );
    state
        .status
        .has_net_caps = has_packet_capture_privileges().unwrap_or(false);
    if !state
        .status
        .has_net_caps
        && state
            .run
            .detected_socket
            .is_none()
    {
        state.open_caps_modal();
    }
    (state, from_reexec, pending_action)
}

/// Returns a conflict message when a background scan, restart cycle, or speed check blocks daemon actions.
pub fn daemon_action_conflict(scan_busy: bool, cycle_busy: bool, speed_busy: bool) -> Option<&'static str>
{
    if scan_busy
    {
        return Some("Stop the active scan on Tab 1 first.");
    }
    if cycle_busy
    {
        return Some("Wait for the active daemon restart cycle to finish first.");
    }
    if speed_busy
    {
        return Some("Wait for or cancel the Tab 4 speed test first.");
    }
    None
}

/// Runs `action_fn` when no background scan, restart cycle, or speed job conflicts.
fn run_when_daemon_idle<F: FnOnce(&mut AppState, &mut TuiSessionHandles)>(
    state: &mut AppState,
    rt: &mut TuiSessionHandles,
    action_fn: F,
)
{
    let scan_busy = rt
        .active_scan
        .is_some()
        || rt
            .pending_scan
            .is_some();
    let cycle_busy = rt
        .cycle
        .is_some();
    let speed_busy = rt
        .speed_job
        .is_some();
    if let Some(reason) = daemon_action_conflict(scan_busy, cycle_busy, speed_busy)
    {
        state.status_banner = reason.to_owned();
    }
    else
    {
        action_fn(state, rt);
    }
}

/// Dispatches Tab 2 daemon lifecycle and Tab 4 speed-check [`AppAction`] commands.
fn handle_daemon_or_speed_action(action: AppAction, state: &mut AppState, rt: &mut TuiSessionHandles)
{
    match action
    {
        AppAction::StartDaemon => run_when_daemon_idle(state, rt, |st, handles| {
            if handles
                .tab2_session
                .is_none()
            {
                try_start_or_attach(st, &mut handles.tab2_session);
            }
        }),
        AppAction::StopDaemon => stop_local_daemon(state, &mut rt.tab2_session, &mut rt.session),
        AppAction::DetachDaemon =>
        {
            if let Some(Tab2Session::Remote(mut remote)) = rt
                .tab2_session
                .take()
            {
                remote.detach();
                state
                    .run
                    .auto_reattach = false;
                state.set_detached(
                    "[detach] detached from remote nfqws2 (daemon still running).".to_owned(),
                    "Detached from remote daemon.".to_owned(),
                );
            }
        }
        AppAction::ReloadRemoteLists =>
        {
            if let Some(Tab2Session::Remote(remote)) = rt
                .tab2_session
                .as_ref()
                && let Err(err) = remote.send_command(&Request::ReloadLists)
            {
                state.push_run_log(format!("[error] {err}"));
                state.status_banner = err;
            }
        }
        AppAction::StopRemoteDaemon => execute_remote_stop(state, &mut rt.tab2_session),
        AppAction::RestartDaemon => run_when_daemon_idle(state, rt, |st, handles| {
            handles.cycle = begin_restart(st, &mut handles.tab2_session, &mut handles.session);
        }),
        AppAction::RunSpeedTest => run_when_daemon_idle(state, rt, |st, handles| {
            handles.speed_job = begin_speed_test(st, &mut handles.tab2_session, &mut handles.session);
        }),
        AppAction::CancelSpeedTest => cancel_speed_test(&mut rt.speed_job, state),
        _ =>
        {}
    }
}

/// Forwards an optional config/list reload command to an attached remote daemon and updates status.
fn forward_remote_reload(state: &mut AppState, tab2_session: &Option<Tab2Session>, req: Option<Request>)
{
    let (Some(req), Some(Tab2Session::Remote(remote))) = (req, tab2_session.as_ref())
    else
    {
        return;
    };
    let is_lists = matches!(req, Request::ReloadLists);
    let res = remote.send_command(&req);
    if is_lists
    {
        if res.is_ok()
        {
            state
                .status_banner
                .push_str(" & reloaded daemon");
        }
        return;
    }
    let label = state
        .status_banner
        .rsplit_once(" (saved to ")
        .map_or(
            state
                .status_banner
                .as_str(),
            |(l, _)| l,
        );
    state.status_banner = match res
    {
        Ok(()) => format!("{label} (saved & reloaded daemon)"),
        Err(err) => format!("{label} (saved; daemon reload failed: {err})"),
    };
}

/// Dispatches one keyboard [`AppAction`] against background workers and daemon controls.
///
/// Returns `true` when the main TUI event loop should exit.
pub(crate) fn handle_tui_key_action(
    action: AppAction,
    state: &mut AppState,
    rt: &mut TuiSessionHandles,
) -> bool
{
    match action
    {
        AppAction::None =>
        {}
        AppAction::Quit => return true,
        AppAction::StartScan =>
        {
            if rt
                .cycle
                .is_some()
                || rt
                    .speed_job
                    .is_some()
            {
                state.status_banner = "Wait for the active daemon cycle or speed test to finish.".to_owned();
            }
            else if rt
                .active_scan
                .is_none()
                && rt
                    .pending_scan
                    .is_none()
            {
                rt.pending_scan = begin_scan_stopping_daemon(
                    state,
                    &mut rt.active_scan,
                    &mut rt.tab2_session,
                    &mut rt.session,
                );
            }
        }
        AppAction::StopScan =>
        {
            if rt
                .pending_scan
                .take()
                .is_some()
            {
                state
                    .finder
                    .status = crate::tui::FinderStatus::Done;
                state.status_banner = "Cancelled strategy scan while stopping nfqws2.".to_owned();
            }
            else
            {
                cancel_active_scan(state, &mut rt.active_scan, &mut rt.session);
            }
        }
        AppAction::SaveConfig => save_toml_to_disk(state),
        AppAction::ReloadConfig => reload_toml_from_disk(state),
        AppAction::EditConfig => edit_config_in_editor(state, &mut rt.session),
        AppAction::PushConfigToDaemon => push_config_to_daemon(state, &rt.tab2_session),
        AppAction::StartDaemon
        | AppAction::StopDaemon
        | AppAction::DetachDaemon
        | AppAction::ReloadRemoteLists
        | AppAction::StopRemoteDaemon
        | AppAction::RestartDaemon
        | AppAction::RunSpeedTest
        | AppAction::CancelSpeedTest => handle_daemon_or_speed_action(action, state, rt),
        AppAction::DeleteSelectedDomain =>
        {
            let req = delete_selected_hostlist_domain(state);
            forward_remote_reload(state, &rt.tab2_session, req);
        }
        AppAction::MoveHostlistEntry =>
        {
            let req = move_selected_hostlist_entry(state);
            forward_remote_reload(state, &rt.tab2_session, req);
        }
        AppAction::ReloadLists =>
        {
            let req = reload_hostlist_entries(state);
            forward_remote_reload(state, &rt.tab2_session, req);
        }
        AppAction::ToggleAutohostlistDebug => toggle_autohostlist_debug(state),
        AppAction::SaveAppConfig => save_app_config_from_settings(state),
        AppAction::SaveHintsPrefs =>
        {
            if let Err(err) = save_hints_prefs_only(
                &state.app_config_path,
                &state
                    .hints
                    .prefs,
            )
            {
                state.status_banner = format!("Save [hints] failed: {err}");
            }
        }
        AppAction::ReloadAppConfig => reload_app_config_from_disk(state),
        AppAction::EditAppConfig => edit_app_config_in_editor(state, &mut rt.session),
        AppAction::SubmitModal =>
        {
            if state
                .modal
                .as_ref()
                .is_some_and(|m| m.purpose == ModalPurpose::UninstallHost)
            {
                let conflict = daemon_action_conflict(
                    rt.active_scan
                        .is_some()
                        || rt
                            .pending_scan
                            .is_some(),
                    rt.cycle
                        .is_some(),
                    rt.speed_job
                        .is_some(),
                );
                let has_local = matches!(rt.tab2_session, Some(Tab2Session::Local(_)));
                let has_remote = matches!(rt.tab2_session, Some(Tab2Session::Remote(_)));
                if let Err(err) = prepare_host_uninstall(conflict, has_local, has_remote, || {
                    stop_local_daemon(state, &mut rt.tab2_session, &mut rt.session);
                })
                {
                    if let Some(modal) = state
                        .modal
                        .as_mut()
                    {
                        modal.error = Some(err);
                    }
                    return false;
                }
            }
            match submit_auth_modal(state, &mut rt.active_scan, &mut rt.tab2_session)
            {
                ModalSubmitOutcome::Continue =>
                {}
                #[cfg(not(windows))]
                ModalSubmitOutcome::ReexecAfterExit =>
                {
                    rt.reexec_after_exit = true;
                    return true;
                }
                ModalSubmitOutcome::ExitCleanly => return true,
            }
        }
        AppAction::SubmitPrompt =>
        {
            let req = submit_prompt_modal(state, &mut rt.web_ui);
            forward_remote_reload(state, &rt.tab2_session, req);
        }
        AppAction::StopWebUi => stop_web_ui(state, &mut rt.web_ui),
        AppAction::CopyWebPasscode => copy_web_passcode(state),
        AppAction::CopyContextText => copy_context_selection(state),
        AppAction::PasteClipboard => paste_clipboard_into_state(state),
        AppAction::OpenWebUi => open_web_ui(state),
    }
    false
}

/// Tears down active scans, embedded web UI, and daemon sessions, then optionally re-execs `zapret-rs`.
fn teardown_tui_session(state: &mut AppState, mut rt: TuiSessionHandles) -> Result<(), String>
{
    if let Some(mut scan) = rt
        .active_scan
        .take()
    {
        scan.shutdown(|g| drop_fw_tui(&mut rt.session, g));
    }
    stop_web_ui(state, &mut rt.web_ui);
    if let Some(sess) = rt
        .tab2_session
        .take()
    {
        match sess
        {
            Tab2Session::Local(mut daemon) => daemon.shutdown(|g| drop_fw_tui(&mut rt.session, g)),
            Tab2Session::Remote(mut remote) => remote.detach(),
        }
    }
    if rt.reexec_after_exit
    {
        let _ = rt
            .session
            .terminal
            .draw(|f| draw_app(f, state));
        rt.session
            .restore_on_drop = false;
        drop(rt.session);

        let exe = std::env::current_exe()
            .map_err(|err| format!("failed to resolve current executable for restart: {err}"))?;
        let args: Vec<_> = std::env::args_os()
            .skip(1)
            .collect();
        let mut cmd = Command::new(&exe);
        cmd.args(args)
            .env(SEAMLESS_REEXEC_ENV, "1");
        if let Some(encoded) = ReexecSnapshot::capture(state).encode()
        {
            cmd.env(REEXEC_STATE_ENV, encoded);
        }
        #[cfg(unix)]
        let err = cmd.exec();
        #[cfg(not(unix))]
        let err = match cmd.status()
        {
            Ok(status) => std::process::exit(
                status
                    .code()
                    .unwrap_or(1),
            ),
            Err(err) => err,
        };
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        return Err(format!("failed to restart {}: {err}", exe.display()));
    }
    if !rt.reexec_after_exit
    {
        state.save_finder_prefs();
    }
    drop(rt.session);
    Ok(())
}

/// Executes the interactive `ratatui` TUI event loop until the user quits cleanly.
pub fn run_tui(opts: TuiOptions) -> Result<(), String>
{
    let (mut state, from_reexec, pending_action) = initialize_tui_state(opts);
    state
        .status
        .bg_probe_available = true;
    let mut rt = TuiSessionHandles {
        session: TerminalSession::enter(state.mouse_capture)?,
        active_scan: None,
        pending_scan: None,
        tab2_session: None,
        cycle: None,
        speed_job: None,
        web_ui: None,
        status_probe: StatusProbeJob::default(),
        probe_tick: 0,
        autolist_tick: 0,
        reexec_after_exit: false,
    };
    rt.status_probe
        .spawn(&mut state);

    if let Some(sock) = state
        .run
        .detected_socket
        .clone()
        && attach_to_socket(&mut state, &mut rt.tab2_session, sock)
        && !from_reexec
    {
        state.tab = ActiveTab::Run;
    }
    if state
        .status
        .has_net_caps
    {
        match pending_action
        {
            Some(PostCapsAction::StartScan) =>
            {
                rt.pending_scan = begin_scan_stopping_daemon(
                    &mut state,
                    &mut rt.active_scan,
                    &mut rt.tab2_session,
                    &mut rt.session,
                );
            }
            Some(PostCapsAction::StartDaemon)
                if rt
                    .tab2_session
                    .is_none() =>
            {
                try_start_or_attach(&mut state, &mut rt.tab2_session);
            }
            _ =>
            {}
        }
    }

    let mut needs_redraw = true;
    loop
    {
        let worker_changed = tick_tui_workers(&mut state, &mut rt);
        if needs_redraw || worker_changed || has_active_background_work(&state, &rt)
        {
            rt.session
                .terminal
                .draw(|f| draw_app(f, &state))
                .map_err(|err| format!("terminal draw failed: {err}"))?;
            needs_redraw = false;
        }
        let (quit, input_changed) = drain_tui_events(&mut state, &mut rt)?;
        needs_redraw |= input_changed;
        if quit
        {
            break;
        }
    }

    teardown_tui_session(&mut state, rt)
}
