//! External subprocess/FFI status probes (`WinDivert`/`nft`, `curl`, `netsh`) and async background job.

/// Path checks for `WinDivert64.sys` on Windows.
#[cfg(windows)]
use std::path::Path;
/// Subprocess probes for `curl --version` and `nft --version`.
use std::process::{Command, Stdio};
/// Non-blocking MPSC receiver polling completed [`StatusProbeCache`] snapshots from the worker thread.
use std::sync::mpsc::{self, Receiver, TryRecvError};
/// Background worker thread spawner isolating `netsh`/`curl`/DLL checks from UI frames.
use std::thread;

/// Windows dynamic `WinDivert.dll` loader probe.
#[cfg(windows)]
use crate::intercepter::windivert_ffi::WinDivertApi;
/// HTTP/3 capability feature parser shared with [`CurlProbeBackend`].
use crate::tools::strat::probe::parse_curl_http3_feature;
/// `curl` probe backend, OS DNS snapshot type, Windows service state enum, and DNS status detector.
use crate::tools::{CurlProbeBackend, DnsStatus, ScServiceState, detect_dns_status};
/// `curl` probe backend, OS DNS snapshot, Windows runner state enum, and background query helpers.
#[cfg(windows)]
use crate::tools::{is_windows_task_installed, query_windows_service_state};
/// Contextual hint identifier attached to external driver and probe rows.
use crate::tui::hints::HintId;
/// Mutable TUI application state updated when a background probe completes.
use crate::tui::state::AppState;
/// Component health status structs constructed by external checks.
use crate::tui::status::check::{ComponentCheck, ComponentHealth};
/// Active top-level tab enum checked to decide whether checks need immediate rebuild.
use crate::tui::types::ActiveTab;

/// Cached results from slow external component probes (`Packet Driver`, `Probe (curl)`, OS DNS).
#[derive(Debug, Clone)]
pub struct StatusProbeCache
{
    /// Cached WinDivert / `nft` packet driver check row.
    pub driver: ComponentCheck,
    /// Cached `curl --version` check row.
    pub curl: ComponentCheck,
    /// Cached OS network adapter, DNS servers, and DoH/DoT status.
    pub dns: DnsStatus,
    /// Cached Windows Service (`zapret-rs`) and Scheduled Task note on Windows targets.
    pub win_svc_note: Option<String>,
}

/// Formats Windows Service (`sc`) and Scheduled Task (`schtasks`) status concisely for Tab 5.
pub fn format_windows_background_runner_note(service_state: ScServiceState, task_installed: bool) -> String
{
    let svc_str = match service_state
    {
        ScServiceState::Missing => "not installed",
        ScServiceState::Stopped => "stopped",
        ScServiceState::StopPending => "stopping",
        ScServiceState::Running => "running",
        ScServiceState::Other => "pending",
    };
    let task_str = if task_installed { "installed" } else { "not installed" };
    format!("Windows Service (zapret-rs): {svc_str} | Scheduled Task: {task_str}")
}

/// Checks WinDivert (`WinDivert.dll` + `WinDivert64.sys`) on Windows or `nftables` / `NFQUEUE` on Linux.
fn check_packet_driver_raw(exe_path: &str, no_nft: bool) -> ComponentCheck
{
    #[cfg(windows)]
    {
        let _ = no_nft;
        let dll_res = WinDivertApi::load();
        let exe_dir = Path::new(exe_path).parent();
        let sys_beside_exe = exe_dir.is_some_and(|d| {
            d.join("WinDivert64.sys")
                .is_file()
        });
        let sys_in_system = Path::new(r"C:\Windows\System32\drivers\WinDivert64.sys").is_file();
        let sys_ok = sys_beside_exe || sys_in_system;
        match (dll_res, sys_ok)
        {
            (Ok(_), true) => ComponentCheck {
                name: "Packet Driver",
                hint: HintId::StatusDriver,
                health: ComponentHealth::Ok,
                summary: "WinDivert.dll + WinDivert64.sys ready".to_owned(),
                detail: "WinDivert 2.2 DLL loaded cleanly and WinDivert64.sys kernel driver is present."
                    .to_owned(),
            },
            (Ok(_), false) => ComponentCheck {
                name: "Packet Driver",
                hint: HintId::StatusDriver,
                health: ComponentHealth::Warn,
                summary: "WinDivert.dll loaded; WinDivert64.sys not beside exe".to_owned(),
                detail: "WinDivert.dll loaded, but WinDivert64.sys was not found next to zapret-rs.exe or in System32\\drivers. Keep WinDivert64.sys in the same folder as zapret-rs.exe."
                    .to_owned(),
            },
            (Err(err), _) => ComponentCheck {
                name: "Packet Driver",
                hint: HintId::StatusDriver,
                health: ComponentHealth::Err,
                summary: "WinDivert.dll unavailable".to_owned(),
                detail: format!(
                    "Failed to load WinDivert.dll ({err}). Place WinDivert.dll and WinDivert64.sys from WinDivert-2.2.2-A next to zapret-rs.exe."
                ),
            },
        }
    }
    #[cfg(not(windows))]
    {
        let _ = exe_path;
        if no_nft
        {
            return ComponentCheck {
                name: "Packet Driver",
                hint: HintId::StatusDriver,
                health: ComponentHealth::Warn,
                summary: "NFQUEUE | manual nftables (--no-nft)".to_owned(),
                detail: "Automatic nftables management is disabled (--no-nft); ensure your own NFQUEUE rules are loaded."
                    .to_owned(),
            };
        }
        match crate::runtime::resolve_trusted_system_bin("nft").and_then(|bin| {
            Command::new(bin)
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()
        })
        {
            Ok(out)
                if out
                    .status
                    .success() =>
            {
                let ver = String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .to_owned();
                ComponentCheck {
                    name: "Packet Driver",
                    hint: HintId::StatusDriver,
                    health: ComponentHealth::Ok,
                    summary: format!("NFQUEUE + {ver}"),
                    detail: format!("Detected {ver} for automatic temporary nftables queue rules."),
                }
            }
            Ok(out) => ComponentCheck {
                name: "Packet Driver",
                hint: HintId::StatusDriver,
                health: ComponentHealth::Err,
                summary: format!("nft exited with {}", out.status),
                detail: "nft binary returned non-zero status; pass --no-nft or verify nftables installation."
                    .to_owned(),
            },
            Err(err) => ComponentCheck {
                name: "Packet Driver",
                hint: HintId::StatusDriver,
                health: ComponentHealth::Err,
                summary: "nft binary not found".to_owned(),
                detail: format!("Failed to run nft ({err}). Install nftables or launch with --no-nft."),
            },
        }
    }
}

/// Checks `curl` availability, version, and `--http3-only` support in a single subprocess spawn.
fn check_curl_probe() -> ComponentCheck
{
    let backend = CurlProbeBackend::default();
    let ver_out = Command::new(backend.curl_bin())
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    match ver_out
    {
        Ok(out)
            if out
                .status
                .success() =>
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let first_line = text
                .lines()
                .next()
                .unwrap_or("curl")
                .trim();
            let short_ver = first_line
                .split(" (")
                .next()
                .unwrap_or(first_line)
                .trim();
            if parse_curl_http3_feature(&text)
            {
                ComponentCheck {
                    name: "Probe (curl)",
                    hint: HintId::StatusProbe,
                    health: ComponentHealth::Ok,
                    summary: format!("{short_ver} (HTTP/3 ready)"),
                    detail: format!("{first_line} — HTTP/1.1, TLS 1.2/1.3, and HTTP/3 probes are supported."),
                }
            }
            else
            {
                ComponentCheck {
                    name: "Probe (curl)",
                    hint: HintId::StatusProbe,
                    health: ComponentHealth::Warn,
                    summary: format!("{short_ver} (no HTTP/3)"),
                    detail: format!(
                        "{first_line} — HTTP/1.1 and TLS 1.2/1.3 work, but HTTP/3 (ngtcp2/quiche) is unavailable and will be skipped."
                    ),
                }
            }
        }
        Ok(out) => ComponentCheck {
            name: "Probe (curl)",
            hint: HintId::StatusProbe,
            health: ComponentHealth::Err,
            summary: format!("curl exited with {}", out.status),
            detail:
                "curl --version failed; Strategy Finder and Speed Test require a working curl binary on PATH."
                    .to_owned(),
        },
        Err(err) => ComponentCheck {
            name: "Probe (curl)",
            hint: HintId::StatusProbe,
            health: ComponentHealth::Err,
            summary: "curl not found on PATH".to_owned(),
            detail: format!("Failed to execute curl ({err}). Install curl and ensure it is on PATH."),
        },
    }
}

/// Runs all slow subprocess/FFI checks once (`Packet Driver`, `Probe (curl)`, OS DNS, Windows runner).
pub fn probe_external_status(exe_path: &str, no_nft: bool) -> StatusProbeCache
{
    #[cfg(windows)]
    let win_svc_note = Some(format_windows_background_runner_note(
        query_windows_service_state(),
        is_windows_task_installed(),
    ));
    #[cfg(not(windows))]
    let win_svc_note = None;

    StatusProbeCache {
        driver: check_packet_driver_raw(exe_path, no_nft),
        curl: check_curl_probe(),
        dns: detect_dns_status(),
        win_svc_note,
    }
}

/// Single-flight background probe job avoiding UI-thread blocking on Windows `netsh` / `curl`.
#[derive(Default)]
pub(crate) struct StatusProbeJob
{
    /// Pending worker channel receiving completed [`StatusProbeCache`] results.
    rx: Option<Receiver<StatusProbeCache>>,
}

impl StatusProbeJob
{
    /// Returns `true` when a background probe worker is currently running.
    pub(crate) fn is_running(&self) -> bool
    {
        self.rx
            .is_some()
    }

    /// Starts an asynchronous probe pass if none is already in flight.
    pub(crate) fn spawn(&mut self, state: &mut AppState)
    {
        if self
            .rx
            .is_some()
        {
            return;
        }
        state
            .status
            .refresh_pending = true;
        let exe_path = state
            .status
            .exe_path
            .clone();
        let no_nft = state
            .finder
            .no_nft;
        let (tx, rx) = mpsc::channel();
        if thread::Builder::new()
            .name("tui-status-probe".to_owned())
            .spawn(move || {
                let _ = tx.send(probe_external_status(&exe_path, no_nft));
            })
            .is_ok()
        {
            self.rx = Some(rx);
        }
        else
        {
            state
                .status
                .refresh_pending = false;
        }
    }

    /// Polls any completed probe result, updates `state.status.probe_cache`, and starts requested refreshes.
    ///
    /// Returns `true` when Tab 5 status rows were refreshed and the frame should be redrawn.
    pub(crate) fn poll(&mut self, state: &mut AppState) -> bool
    {
        let mut updated = false;
        if let Some(rx) = &self.rx
        {
            match rx.try_recv()
            {
                Ok(cache) =>
                {
                    self.rx = None;
                    state
                        .status
                        .refresh_pending = false;
                    state
                        .status
                        .probe_cache = Some(cache);
                    if state.tab == ActiveTab::Status
                        || !state
                            .status
                            .checks
                            .is_empty()
                    {
                        state.refresh_status_checks();
                    }
                    updated = true;
                }
                Err(TryRecvError::Disconnected) =>
                {
                    self.rx = None;
                    state
                        .status
                        .refresh_pending = false;
                }
                Err(TryRecvError::Empty) =>
                {}
            }
        }
        if self
            .rx
            .is_none()
            && state
                .status
                .refresh_pending
        {
            self.spawn(state);
        }
        updated
    }
}
