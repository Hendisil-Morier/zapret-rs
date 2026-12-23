//! Shared control IPC, error enum, timer-loop, port-range, and packet-dispatch helpers across daemons.

/// Interior mutability for sharing [`DesyncEngine`] across event-loop callbacks.
use std::cell::RefCell;
/// Path passed into daemon metadata and control server startup.
use std::path::Path;
/// Path buffer carried inside Lua script and list file diagnostics.
#[cfg(target_os = "linux")]
use std::path::PathBuf;
/// Shared lock-free telemetry hub for control IPC subscribers.
use std::sync::Arc;
/// Poll timeout duration derived from the active timer pool deadline.
use std::time::Duration;

/// Typed `thiserror` derive macro implemented across `zapret-rs` domain error enums.
use thiserror::Error;

/// Resolved application config, CLI options, error type, and resolver shared by OS daemon runners.
use crate::config::{AppConfig, CliArgs, ConfigError, resolve_config};
/// Cross-platform control IPC server, error type, metadata payload, and telemetry hub.
use crate::control::{
    ControlServer, ControlServerConfig, ControlServerError, DaemonStatusMeta, TelemetryHub,
};
/// Stateful DPI desync engine and profile-name collector.
use crate::desync::{DesyncEngine, collect_profile_names};
/// Unified library-wide error enum aggregating core subsystem errors.
use crate::error::ZapretError;
/// Packet decision verdict, error type, and captured queued packet passed through the engine.
use crate::intercepter::{Decision, IntercepterError, QueuedPacket};
/// Embedded LuaJIT initialization, script loading, and callback errors.
use crate::lua::LuaEngineError;
/// Raw L3 socket / WinDivert injector errors.
use crate::rawsend::RawSendError;
/// Process error type and global Ctrl-C / shutdown flag shared by no-intercept daemon loops.
use crate::runtime::{ProcessError, quit_flag};
/// Shared packet counters and decoded packet telemetry record builder.
use crate::telemetry::{PacketCounters, build_packet_record};
/// Monotonic boottime clock, scheduled Lua timer pool, and `--intercept=0` runner.
use crate::timer::{TimerPool, boottime_ms, duration_until, run_no_intercept_callbacks};
/// Fallback `config.toml` daemon override loader when CLI/`nfqws2.toml` omit them.
use crate::tools::daemon::overrides::DaemonAppOverrides;
/// Inclusive TCP/UDP port range collector matching active `engine` profiles.
use crate::tools::strat::firewall::{PortRangePair, collect_config_port_ranges};

/// Unified error type surfaced cleanly from `nfqws2` startup and event loops.
#[derive(Debug, Error)]
pub enum DaemonError
{
    /// Core library subsystem error forwarded transparently through [`ZapretError`].
    #[error("{0}")]
    Core(#[from] ZapretError),
    /// Temporary `nftables` queue rule installation failure when `--nft` is enabled.
    #[cfg(target_os = "linux")]
    #[error("temporary nftables setup failed: {0}")]
    Nft(#[source] std::io::Error),
    /// Referenced `--lua-init` script file could not be opened under active privileges.
    #[cfg(target_os = "linux")]
    #[error("cannot open Lua init script '{}': {source}", path.display())]
    ScriptIo
    {
        /// Filesystem path of the unreadable startup Lua script.
        path: PathBuf,
        /// Underlying OS error returned by `File::open`.
        #[source]
        source: std::io::Error,
    },
    /// Referenced hostlist, ipset, autohostlist, or debug log file failed validation.
    #[cfg(target_os = "linux")]
    #[error("cannot load list file '{}': {source}", path.display())]
    ListIo
    {
        /// Filesystem path of the invalid or inaccessible list file.
        path: PathBuf,
        /// Underlying OS or gzip decoding error.
        #[source]
        source: std::io::Error,
    },
}

/// Forwards subsystem error enums into [`DaemonError::Core`] via [`ZapretError`].
macro_rules! impl_daemon_from_core {
    ( $( $err:ty ),+ $(,)? ) => {
        $(
            impl From<$err> for DaemonError
            {
                fn from(err: $err) -> Self
                {
                    Self::Core(err.into())
                }
            }
        )+
    };
}

impl_daemon_from_core!(
    ConfigError,
    ControlServerError,
    ProcessError,
    RawSendError,
    LuaEngineError,
    IntercepterError,
    std::io::Error,
);

/// Resolves `AppConfig` from CLI/`nfqws2.toml`, falling back to sibling `config.toml` overrides.
pub(crate) fn resolve_daemon_config(cli: &CliArgs) -> Result<AppConfig, DaemonError>
{
    let mut config = resolve_config(cli)?;
    DaemonAppOverrides::load_for_nfqws2_config(
        cli.config
            .as_deref(),
    )
    .apply_fallback_to_app_config(cli, &mut config);
    Ok(config)
}

/// Maximum timer/command poll slice when control IPC is active.
const CONTROL_LOOP_TIMEOUT_CAP: Duration = Duration::from_millis(50);

/// Optional telemetry hub and control IPC server handles created during daemon startup.
pub(crate) type ControlSessionHandles = (Option<Arc<TelemetryHub>>, Option<ControlServer>);

/// Collects inclusive `(tcp_ranges, udp_ranges)` matching the active `engine` profiles.
pub(crate) fn collect_engine_port_ranges(qnum: u16, fwmark: u32, engine: &DesyncEngine) -> PortRangePair
{
    let mut cfg = AppConfig { qnum, fwmark, ..AppConfig::default() };
    cfg.profiles = engine
        .profiles()
        .iter()
        .map(|p| (**p).clone())
        .collect();
    collect_config_port_ranges(&cfg)
}

/// Starts the telemetry hub and control IPC listener on `socket_path` when provided.
pub(crate) fn start_control_session_common(
    socket_path: &Path,
    config: &AppConfig,
    engine: &DesyncEngine,
    config_path: Option<&Path>,
) -> Result<ControlSessionHandles, DaemonError>
{
    let meta = DaemonStatusMeta {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        qnum: config.qnum,
        fwmark: config.fwmark,
        intercept: config.intercept,
        profile_names: collect_profile_names(engine.profiles()),
        config_path: config_path.map(|p| {
            p.display()
                .to_string()
        }),
    };
    let hub = TelemetryHub::new(Arc::new(PacketCounters::default()), meta, config.control_pass_sample);
    hub.sync_active_network(engine.network_epoch(), || engine.active_network_summary());
    let srv_cfg = ControlServerConfig::new(socket_path.to_path_buf(), env!("CARGO_PKG_VERSION"));
    let srv = ControlServer::start(srv_cfg, Arc::clone(&hub))?;
    Ok((Some(hub), Some(srv)))
}

/// Runs Lua GC and expired timer callbacks, returning the next bounded poll timeout.
pub(crate) fn tick_engine_timers(engine: &RefCell<DesyncEngine>, has_hub: bool) -> Option<Duration>
{
    let now = boottime_ms();
    let deadline = {
        let eng = engine.borrow();
        eng.runtime()
            .do_gc(now);
        TimerPool::run_expired(
            eng.runtime()
                .timer_pool(),
            eng.runtime()
                .lua(),
            now,
        )
    };
    let wait = duration_until(deadline, boottime_ms());
    if has_hub
    {
        Some(wait.map_or(CONTROL_LOOP_TIMEOUT_CAP, |d| d.min(CONTROL_LOOP_TIMEOUT_CAP)))
    }
    else
    {
        wait
    }
}

/// Runs the shared `--intercept=0` timer and Lua GC loop until shutdown, invoking `poll_extra` each tick.
pub(crate) fn run_engine_no_intercept_loop<F>(engine: &RefCell<DesyncEngine>, poll_extra: F)
where
    F: FnMut(),
{
    run_no_intercept_callbacks(
        quit_flag(),
        poll_extra,
        || {
            engine
                .borrow()
                .runtime()
                .timer_pool()
                .borrow()
                .is_empty()
        },
        || {
            engine
                .borrow()
                .runtime()
                .timer_pool()
                .borrow_mut()
                .next_deadline_ms()
        },
        || {
            let eng = engine.borrow();
            let now = boottime_ms();
            eng.runtime()
                .do_gc(now);
            TimerPool::run_expired(
                eng.runtime()
                    .timer_pool(),
                eng.runtime()
                    .lua(),
                now,
            )
        },
    );
}

/// Processes one captured packet through `engine` and publishes telemetry when `hub` is active.
pub(crate) fn dispatch_daemon_packet(
    engine: &RefCell<DesyncEngine>,
    hub: Option<&TelemetryHub>,
    pkt: &QueuedPacket<'_>,
) -> Decision
{
    if let Some(active_hub) = hub
    {
        let eng = engine.borrow();
        if !active_hub.has_subscribers()
        {
            let (decision, verdict) = eng.process_packet_with_verdict(pkt);
            active_hub
                .counters()
                .record_verdict(verdict);
            active_hub.sync_active_network(eng.network_epoch(), || eng.active_network_summary());
            return decision;
        }
        let (decision, outcome) = eng.process_packet_traced(pkt);
        active_hub.sync_active_network(eng.network_epoch(), || eng.active_network_summary());
        let (seq, verdict) = active_hub
            .counters()
            .record_outcome(&outcome);
        if active_hub.should_publish(verdict)
        {
            active_hub.publish_packet(build_packet_record(seq, pkt, &outcome));
        }
        decision
    }
    else
    {
        engine
            .borrow()
            .process_packet(pkt)
    }
}
