//! Linux `nfqws2` NFQUEUE daemon startup pipeline, control IPC wiring, and event loop.

/// Interior mutability for sharing the pre-initialized [`PacketSender`] with Lua desync callbacks.
use std::cell::RefCell;
/// Readability validation of `--lua-init` script files prior to privilege drop and `--dry-run` exit.
use std::fs::File;
/// Classification of `EACCES`/`EPERM` when skipping raw socket preinit in `--intercept=0` mode.
use std::io::ErrorKind;
/// Path buffer carried inside file I/O diagnostics and control socket setup.
use std::path::Path;
/// Reference counting for injecting [`RawSender`] into [`DesyncEngine`].
use std::rc::Rc;
/// Shared lock-free telemetry hub for control socket subscribers.
use std::sync::Arc;
/// Poll timeout duration derived from the active timer pool deadline.
use std::time::Duration;

/// CLI arguments and config model (`AppConfig`).
use crate::config::{AppConfig, CliArgs, LuaInitEntry};
/// Unix control socket server, telemetry hub, and directory helpers.
use crate::control::{ControlServer, TelemetryHub, prepare_control_socket_dir, resolve_control_socket_path};
/// Core stateful DPI desync engine, list-file validation, and control command/reload helpers.
use crate::desync::{DesyncEngine, drain_hub_commands, verify_config_list_files};
/// Linux NFQUEUE interception listener and configuration.
use crate::intercepter::{QueueCatcher, QueueConfig};
/// Packet sender trait, Linux raw socket sender, and socket error variants.
use crate::rawsend::{PacketSender, RawSendError, RawSender};
/// Process lifecycle management: PID files, `chdir`, privilege drop, caps, signals, writable dir, and daemonization.
use crate::runtime::{
    PidFileGuard, apply_chdir, daemonize, drop_privileges_for, install_signal_handlers, prepare_writable_dir,
    quit_flag, resolve_identity, retain_net_capabilities_for, take_reload_requested,
};
/// Shared daemon startup and event-loop error type.
use crate::tools::daemon::common::DaemonError;
/// Shared daemon control, config fallback, timer-loop, port-range, and packet-dispatch helpers.
use crate::tools::daemon::common::{
    collect_engine_port_ranges, dispatch_daemon_packet, resolve_daemon_config, run_engine_no_intercept_loop,
    start_control_session_common, tick_engine_timers,
};
/// OS-agnostic firewall handle and range-aware port collection helpers.
use crate::tools::strat::firewall::{FirewallHandle, collect_config_port_ranges};
/// Temporary `nftables` firewall guard backend used by `--nft`.
use crate::tools::strat::nft::NftFirewallBackend;

/// Checks that every `LuaInitEntry::File` script can be opened before `--dry-run` exits or loops begin.
fn verify_lua_init_files(entries: &[LuaInitEntry]) -> Result<(), DaemonError>
{
    for entry in entries
    {
        if let LuaInitEntry::File(path) = entry
        {
            File::open(path).map_err(|source| DaemonError::ScriptIo { path: path.clone(), source })?;
        }
    }
    Ok(())
}

/// Validates all hostlists, ipsets, autohostlists, and autohostlist debug log paths (`test_list_files`).
fn verify_list_files(config: &AppConfig) -> Result<(), DaemonError>
{
    verify_config_list_files(config).map_err(|(path, source)| DaemonError::ListIo { path, source })
}

/// Processes pending `SIGHUP` reloads and control-socket commands, refreshing `--nft` rules if needed.
fn poll_signals_and_commands(
    engine: &RefCell<DesyncEngine>,
    hub: Option<&TelemetryHub>,
    config: &AppConfig,
    config_dir: Option<&Path>,
    fw_guard: Option<&mut Option<Box<dyn FirewallHandle>>>,
)
{
    if take_reload_requested()
    {
        if config.debug
        {
            eprintln!("nfqws2: SIGHUP received, reloading lists");
        }
        engine
            .borrow()
            .reload_lists();
    }
    let Some(active_hub) = hub
    else
    {
        return;
    };
    let swapped = drain_hub_commands(
        &mut engine.borrow_mut(),
        active_hub,
        config.qnum,
        config.fwmark,
        config_dir,
        quit_flag(),
        config.debug,
    );
    if swapped && let Some(guard @ Some(_)) = fw_guard
    {
        refresh_auto_nft_ports(config.qnum, config.fwmark, &engine.borrow(), guard);
    }
}

/// Runs SIGHUP inspection, control commands, Lua GC, and expired timer callbacks.
fn next_loop_timeout(
    engine: &RefCell<DesyncEngine>,
    hub: Option<&TelemetryHub>,
    config: &AppConfig,
    config_dir: Option<&Path>,
    fw_guard: &mut Option<Box<dyn FirewallHandle>>,
) -> Option<Duration>
{
    poll_signals_and_commands(engine, hub, config, config_dir, Some(fw_guard));
    tick_engine_timers(engine, hub.is_some())
}

/// Refreshes managed `zapret_strat_finder` ports non-interactively after a live `reload_config`.
fn refresh_auto_nft_ports(
    qnum: u16,
    fwmark: u32,
    engine: &DesyncEngine,
    fw_guard: &mut Option<Box<dyn FirewallHandle>>,
)
{
    let (tcp, udp) = collect_engine_port_ranges(qnum, fwmark, engine);
    match NftFirewallBackend::default().install_ranges_non_interactive(qnum, fwmark, &tcp, &udp)
    {
        Ok(new_guard) =>
        {
            if let Some(old) = fw_guard.as_mut()
            {
                old.disarm();
            }
            *fw_guard = Some(new_guard);
        }
        Err(err) => eprintln!("nfqws2: warning: could not refresh --nft rules after reload: {err}"),
    }
}

/// Installs the managed temporary `nftables` queue table when `--nft` (`auto_nft`) is enabled.
fn maybe_install_auto_nft(config: &AppConfig) -> Result<Option<Box<dyn FirewallHandle>>, DaemonError>
{
    if !config.auto_nft || !config.intercept
    {
        return Ok(None);
    }
    let (tcp, udp) = collect_config_port_ranges(config);
    let guard = NftFirewallBackend::default()
        .install_ranges(config.qnum, config.fwmark, &tcp, &udp)
        .map_err(DaemonError::Nft)?;
    if config.debug
    {
        eprintln!(
            "nfqws2: installed auto-cleaned nftables rules on queue {} (fwmark 0x{:08x})",
            config.qnum, config.fwmark
        );
    }
    Ok(Some(guard))
}

/// Daemonizes if requested and writes the active child PID file prior to firewall or IPC setup.
fn prepare_daemon_runtime(config: &AppConfig, pid_guard: &mut Option<PidFileGuard>)
-> Result<(), DaemonError>
{
    if config.daemon
    {
        daemonize()?;
    }
    if let Some(guard) = pid_guard.as_mut()
    {
        guard.write_current_pid()?;
    }
    Ok(())
}

/// Starts the Unix control socket listener and telemetry hub after firewall rules are installed.
fn start_control_session(
    socket_path: Option<&Path>,
    config: &AppConfig,
    engine: &DesyncEngine,
    config_path: Option<&Path>,
) -> Result<(Option<Arc<TelemetryHub>>, Option<ControlServer>), DaemonError>
{
    let Some(path) = socket_path
    else
    {
        return Ok((None, None));
    };
    let (hub, srv) = start_control_session_common(path, config, engine, config_path)?;
    if config.debug
        && let Some(ref server) = srv
    {
        eprintln!(
            "nfqws2: control socket listening at {}",
            server
                .socket_path()
                .display()
        );
    }
    Ok((hub, srv))
}

/// Runs the Linux no-intercept event loop driving timers, signals, and control-socket commands.
fn run_linux_no_intercept_loop(
    engine: &RefCell<DesyncEngine>,
    config: &AppConfig,
    config_dir: Option<&Path>,
    control_socket_path: Option<&Path>,
    config_path: Option<&Path>,
    pid_guard: &mut Option<PidFileGuard>,
) -> Result<(), DaemonError>
{
    prepare_daemon_runtime(config, pid_guard)?;
    let (hub, srv) = start_control_session(control_socket_path, config, &engine.borrow(), config_path)?;
    run_engine_no_intercept_loop(engine, || {
        poll_signals_and_commands(engine, hub.as_deref(), config, config_dir, None);
    });
    if let Some(ctrl) = srv
    {
        ctrl.shutdown();
    }
    Ok(())
}

/// Binds the Netfilter queue catcher, installs optional auto-nftables rules, and runs the packet loop.
fn run_linux_intercept_loop(
    engine: &RefCell<DesyncEngine>,
    config: &AppConfig,
    config_dir: Option<&Path>,
    control_socket_path: Option<&Path>,
    config_path: Option<&Path>,
    pid_guard: &mut Option<PidFileGuard>,
) -> Result<(), DaemonError>
{
    let mut catcher = QueueCatcher::bind(QueueConfig::with_fwmark(config.qnum, config.fwmark))?;
    prepare_daemon_runtime(config, pid_guard)?;
    // Install nftables queue rules before opening control.sock so callers never race Packet Probes.
    let mut fw_guard = maybe_install_auto_nft(config)?;
    let (hub, srv) = start_control_session(control_socket_path, config, &engine.borrow(), config_path)?;
    let loop_result = catcher.run_until(
        quit_flag(),
        || next_loop_timeout(engine, hub.as_deref(), config, config_dir, &mut fw_guard),
        |pkt| dispatch_daemon_packet(engine, hub.as_deref(), pkt),
    );
    drop(fw_guard);
    if let Some(ctrl) = srv
    {
        ctrl.shutdown();
    }
    loop_result?;
    Ok(())
}

/// Executes the `nfqws2` startup pipeline (`chdir`, identity, `preinit`, `droproot`, signals) and event loop.
pub(crate) fn run_daemon_linux(cli: &CliArgs) -> Result<(), DaemonError>
{
    let mut config = resolve_daemon_config(cli)?;
    let _ = crate::tools::lua_bundle::heal_missing_lua_init_entries(&mut config.lua_init, None);
    if let Some(dir) = &config.chdir
    {
        apply_chdir(dir)?;
    }

    let identity = resolve_identity(
        config
            .user
            .as_deref(),
        config
            .uid
            .as_deref(),
    )?;
    verify_lua_init_files(&config.lua_init)?;
    verify_list_files(&config)?;
    if cli.dry_run
    {
        if let Some(id) = &identity
        {
            drop_privileges_for(id, config.intercept, false)?;
            verify_lua_init_files(&config.lua_init)?;
            verify_list_files(&config)?;
        }
        println!("configuration verified");
        return Ok(());
    }

    let control_socket_path = resolve_control_socket_path(&config.control_socket, config.intercept);
    if let Some(writable_cfg) = &config.writable
    {
        let writable_dir = prepare_writable_dir(writable_cfg, identity.as_ref())?;
        if config.debug
        {
            eprintln!("nfqws2: LUA writable dir: {}", writable_dir.display());
        }
    }
    if let Some(ref sock_path) = control_socket_path
    {
        let uid = identity
            .as_ref()
            .map(|id| id.uid);
        let gid = identity
            .as_ref()
            .and_then(|id| {
                id.gids
                    .first()
                    .copied()
            });
        prepare_control_socket_dir(sock_path, uid, gid)?;
    }

    let mut pid_guard = config
        .pidfile
        .as_deref()
        .map(PidFileGuard::create)
        .transpose()?;
    let mut raw_sender = RawSender::new(config.bind_fix4, config.bind_fix6);
    match raw_sender.preinit()
    {
        Ok(()) =>
        {}
        Err(RawSendError::SocketIo(err))
            if !config.intercept && err.kind() == ErrorKind::PermissionDenied =>
        {
            if config.debug
            {
                eprintln!("nfqws2: skipping rawsend preinit without CAP_NET_RAW in --intercept=0 mode");
            }
        }
        Err(err) => return Err(err.into()),
    }
    if let Some(id) = &identity
    {
        drop_privileges_for(id, config.intercept, config.auto_nft)?;
    }
    else if config.intercept
    {
        retain_net_capabilities_for(true, config.auto_nft)?;
    }

    install_signal_handlers()?;
    let sender: Rc<RefCell<dyn PacketSender>> = Rc::new(RefCell::new(raw_sender));
    let config_dir = cli
        .config
        .as_deref()
        .and_then(Path::parent);
    let engine = RefCell::new(DesyncEngine::with_sender(&config, sender)?);

    if !config.intercept
    {
        return run_linux_no_intercept_loop(
            &engine,
            &config,
            config_dir,
            control_socket_path.as_deref(),
            cli.config
                .as_deref(),
            &mut pid_guard,
        );
    }

    run_linux_intercept_loop(
        &engine,
        &config,
        config_dir,
        control_socket_path.as_deref(),
        cli.config
            .as_deref(),
        &mut pid_guard,
    )
}
