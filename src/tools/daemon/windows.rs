//! Windows WinDivert daemon startup pipeline, control IPC wiring, and event loop.

/// Interior mutability for sharing [`DesyncEngine`] across event-loop callbacks.
use std::cell::RefCell;
/// Path type passed to config resolution and control socket setup.
use std::path::Path;
/// Local stop signal enabling filter rebinding on `reload_config` without aborting the daemon.
use std::sync::atomic::{AtomicBool, Ordering};
/// Poll timeout duration derived from the active timer pool deadline.
use std::time::Duration;

/// CLI arguments and config model (`AppConfig`).
use crate::config::{AppConfig, CliArgs};
/// Cross-platform control IPC server, telemetry hub, and directory helpers.
use crate::control::{TelemetryHub, prepare_control_socket_dir, resolve_control_socket_path};
/// Core stateful DPI desync engine and control command dispatcher.
use crate::desync::{DesyncEngine, drain_hub_commands};
/// Windows WinDivert packet intercepter implementing [`PacketIntercepter`].
use crate::intercepter::{PacketIntercepter, WinDivertIntercepter};
/// Console Ctrl-C signal handler, flag reset, and writable directory preparation.
use crate::runtime::{install_signal_handlers, prepare_writable_dir, quit_flag, reset_signal_flags};
/// Shared daemon startup and event-loop error enum.
use crate::tools::daemon::common::DaemonError;
/// Shared daemon control, config fallback, timer-loop, port-range, and packet-dispatch helpers.
use crate::tools::daemon::common::{
    ControlSessionHandles, collect_engine_port_ranges, dispatch_daemon_packet, resolve_daemon_config,
    run_engine_no_intercept_loop, start_control_session_common, tick_engine_timers,
};
/// Target port range collector and WinDivert filter-expression builder.
use crate::tools::strat::firewall::{PortRangePair, collect_config_port_ranges};
/// WinDivert filter string generator matching configured TCP/UDP port ranges.
use crate::tools::strat::windivert::build_windivert_filter_ranges;

/// Advances Lua GC, timers, and pending control IPC commands between captured packets.
///
/// Sets `round_stop` and returns refreshed `(tcp, udp)` port intervals into `pending_ports` when a
/// live `reload_config` changes the active WinDivert port set.
fn poll_windows_loop(
    engine: &RefCell<DesyncEngine>,
    hub: Option<&TelemetryHub>,
    config: &AppConfig,
    config_dir: Option<&Path>,
    active_ports: &PortRangePair,
    pending_ports: &RefCell<Option<PortRangePair>>,
    round_stop: &AtomicBool,
) -> Option<Duration>
{
    if quit_flag().load(Ordering::Acquire)
    {
        round_stop.store(true, Ordering::Release);
        return None;
    }
    if let Some(active_hub) = hub
    {
        let mut eng = engine.borrow_mut();
        let swapped = drain_hub_commands(
            &mut eng,
            active_hub,
            config.qnum,
            config.fwmark,
            config_dir,
            quit_flag(),
            config.debug,
        );
        if swapped
        {
            let new_ports = collect_engine_port_ranges(config.qnum, config.fwmark, &eng);
            if new_ports != *active_ports
            {
                *pending_ports.borrow_mut() = Some(new_ports);
                round_stop.store(true, Ordering::Release);
                return None;
            }
        }
    }
    tick_engine_timers(engine, hub.is_some())
}

/// Starts the Windows control IPC server when configured.
fn start_windows_control_server(
    socket_path: Option<&Path>,
    config: &AppConfig,
    engine: &DesyncEngine,
    config_path: Option<&Path>,
) -> Result<ControlSessionHandles, DaemonError>
{
    let Some(path) = socket_path
    else
    {
        return Ok((None, None));
    };
    prepare_control_socket_dir(path, None, None)?;
    start_control_session_common(path, config, engine, config_path)
}

/// Runs the Windows no-intercept timer and control-hub command loop.
fn run_windows_no_intercept_loop(
    engine: &RefCell<DesyncEngine>,
    hub: Option<&TelemetryHub>,
    config: &AppConfig,
    config_dir: Option<&Path>,
)
{
    run_engine_no_intercept_loop(engine, || {
        if let Some(active_hub) = hub
        {
            let mut eng = engine.borrow_mut();
            drain_hub_commands(
                &mut eng,
                active_hub,
                config.qnum,
                config.fwmark,
                config_dir,
                quit_flag(),
                config.debug,
            );
        }
    });
}

/// Runs the WinDivert packet interception loop, rebinding cleanly when runtime port filters change.
fn run_windows_intercept_loop(
    engine: &RefCell<DesyncEngine>,
    hub: Option<&TelemetryHub>,
    config: &AppConfig,
    config_dir: Option<&Path>,
) -> Result<(), DaemonError>
{
    let mut active_ports = collect_config_port_ranges(config);
    let mut loop_result = Ok(());
    while !quit_flag().load(Ordering::Acquire)
    {
        let filter = build_windivert_filter_ranges(&active_ports.0, &active_ports.1);
        let mut catcher = WinDivertIntercepter::bind(&filter)?;
        let round_stop = AtomicBool::new(false);
        let pending_ports = RefCell::new(None);
        loop_result = catcher.run_until(
            &round_stop,
            || poll_windows_loop(engine, hub, config, config_dir, &active_ports, &pending_ports, &round_stop),
            |pkt| dispatch_daemon_packet(engine, hub, pkt),
        );
        if loop_result.is_err()
        {
            break;
        }
        if let Some(next_ports) = pending_ports.into_inner()
        {
            active_ports = next_ports;
        }
        else
        {
            break;
        }
    }
    loop_result?;
    Ok(())
}

/// Executes the Windows WinDivert daemon startup pipeline and packet event loop.
pub(crate) fn run_daemon_windows(cli: &CliArgs) -> Result<(), DaemonError>
{
    run_daemon_windows_with_ready(cli, || {})
}

/// Executes the Windows WinDivert daemon, invoking `on_ready` right before packet capture starts.
pub(crate) fn run_daemon_windows_with_ready<F: FnOnce()>(
    cli: &CliArgs,
    on_ready: F,
) -> Result<(), DaemonError>
{
    let mut config = resolve_daemon_config(cli)?;
    let _ = crate::tools::lua_bundle::heal_missing_lua_init_entries(&mut config.lua_init, None);
    if let Some(dir) = &config.chdir
    {
        std::env::set_current_dir(dir)?;
    }
    if let Some(writable_cfg) = &config.writable
    {
        let _ = prepare_writable_dir(writable_cfg, None)?;
    }
    if cli.dry_run
    {
        let _ = DesyncEngine::new(&config)?;
        on_ready();
        return Ok(());
    }

    if cli.windows_service
    {
        reset_signal_flags();
    }
    else
    {
        install_signal_handlers()?;
    }
    let config_dir = cli
        .config
        .as_deref()
        .and_then(Path::parent);
    let socket_path = resolve_control_socket_path(&config.control_socket, config.intercept);
    let engine = RefCell::new(DesyncEngine::new(&config)?);
    let (hub, control_server) = start_windows_control_server(
        socket_path.as_deref(),
        &config,
        &engine.borrow(),
        cli.config
            .as_deref(),
    )?;
    on_ready();

    let res = if !config.intercept
    {
        run_windows_no_intercept_loop(&engine, hub.as_deref(), &config, config_dir);
        Ok(())
    }
    else
    {
        run_windows_intercept_loop(&engine, hub.as_deref(), &config, config_dir)
    };
    if let Some(srv) = control_server
    {
        srv.shutdown();
    }
    res
}
