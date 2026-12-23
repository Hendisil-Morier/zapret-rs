//! Native Windows Service Control Manager (`ServiceMain`) wrapper for `zapret-rs daemon --windows-service`.

/// Command-line argument vector passed into SCM service startup registration.
use std::ffi::OsString;
/// Filesystem paths for the daemon config and shared `%ProgramData%\zapret-rs\control.sock` endpoint.
use std::path::Path;

/// Parsed CLI overrides forwarded into [`run_daemon_windows_with_ready`] inside `ServiceMain`.
use crate::config::CliArgs;
/// Unified daemon startup and runtime error enum.
#[cfg(windows)]
use crate::tools::daemon::common::DaemonError;

/// Registered Windows Service name created and managed by `zapret-rs install --service`.
pub const WINDOWS_SERVICE_NAME: &str = "zapret-rs";

/// Constructs CLI arguments executed by the registered Windows Service binary.
pub fn build_windows_service_daemon_args(
    config_path: &Path,
    socket_path: &Path,
) -> Result<Vec<OsString>, String>
{
    let cfg = config_path
        .to_str()
        .ok_or_else(|| "Windows service config path must be UTF-8".to_owned())?;
    let sock = socket_path
        .to_str()
        .ok_or_else(|| "Windows service control socket path must be UTF-8".to_owned())?;
    if cfg.contains('\0') || sock.contains('\0')
    {
        return Err("Windows service path cannot contain NUL bytes".to_owned());
    }
    Ok(vec![
        OsString::from("daemon"),
        OsString::from("--windows-service"),
        OsString::from("--config"),
        OsString::from(cfg),
        OsString::from("--control-socket"),
        OsString::from(sock),
    ])
}

/// Native Win32 `advapi32` Service Control Manager dispatcher and shutdown coordinator.
#[cfg(windows)]
mod scm
{
    /// Shutdown synchronization flag polled by `poll_windows_loop` to stop interception cleanly.
    use std::sync::Mutex;
    /// Atomic `SERVICE_STATUS_HANDLE` updated once `RegisterServiceCtrlHandlerExW` succeeds.
    use std::sync::atomic::{AtomicIsize, Ordering};

    /// Parsed CLI configuration forwarded into `service_main`.
    use crate::config::CliArgs;
    /// UTF-16 NUL-terminated string helper for Win32 SCM registration.
    use crate::runtime::{quit_flag, to_utf16_nul};
    /// Shared daemon runtime error type.
    use crate::tools::daemon::common::DaemonError;
    /// Core WinDivert startup and interception runner.
    use crate::tools::daemon::windows::run_daemon_windows_with_ready;

    /// Windows service runs in its own process (`SERVICE_WIN32_OWN_PROCESS`).
    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    /// Service is completely stopped (`SERVICE_STOPPED`).
    const SERVICE_STOPPED: u32 = 1;
    /// Service is initializing (`SERVICE_START_PENDING`).
    const SERVICE_START_PENDING: u32 = 2;
    /// Service is stopping (`SERVICE_STOP_PENDING`).
    const SERVICE_STOP_PENDING: u32 = 3;
    /// Service is active and intercepting (`SERVICE_RUNNING`).
    const SERVICE_RUNNING: u32 = 4;
    /// Accept `sc stop` control codes (`SERVICE_ACCEPT_STOP`).
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    /// Accept OS shutdown control codes (`SERVICE_ACCEPT_SHUTDOWN`).
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    /// SCM request to stop the service (`SERVICE_CONTROL_STOP`).
    const SERVICE_CONTROL_STOP: u32 = 1;
    /// SCM status poll (`SERVICE_CONTROL_INTERROGATE`).
    const SERVICE_CONTROL_INTERROGATE: u32 = 4;
    /// SCM pre-shutdown notice (`SERVICE_CONTROL_SHUTDOWN`).
    const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
    /// Win32 `NO_ERROR` return code for handled control events.
    const NO_ERROR: u32 = 0;
    /// Win32 `ERROR_CALL_NOT_IMPLEMENTED` for unsupported SCM controls.
    const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

    /// C ABI `SERVICE_STATUS` struct (`winsvc.h`).
    #[repr(C)]
    #[allow(non_snake_case)]
    struct ServiceStatus
    {
        /// Service process type (`SERVICE_WIN32_OWN_PROCESS`).
        dwServiceType: u32,
        /// Current lifecycle state (`SERVICE_*`).
        dwCurrentState: u32,
        /// Accepted control bitmask (`SERVICE_ACCEPT_*`).
        dwControlsAccepted: u32,
        /// Win32 error code (`0` on success, `1` on daemon failure).
        dwWin32ExitCode: u32,
        /// Service-specific exit code (`0`).
        dwServiceSpecificExitCode: u32,
        /// Progress counter during pending transitions.
        dwCheckPoint: u32,
        /// Wait estimate in milliseconds during pending transitions.
        dwWaitHint: u32,
    }

    /// C ABI `SERVICE_TABLE_ENTRYW` struct (`winsvc.h`).
    #[repr(C)]
    #[allow(non_snake_case)]
    struct ServiceTableEntryW
    {
        /// NUL-terminated UTF-16 service name (or null sentinel).
        lpServiceName: *const u16,
        /// Entrypoint callback (`ServiceMain`).
        lpServiceProc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn StartServiceCtrlDispatcherW(service_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            service_name: *const u16,
            handler_proc: Option<
                unsafe extern "system" fn(u32, u32, *mut std::ffi::c_void, *mut std::ffi::c_void) -> u32,
            >,
            context: *mut std::ffi::c_void,
        ) -> isize;
        fn SetServiceStatus(service_status: isize, status: *const ServiceStatus) -> i32;
    }

    /// Registered SCM `SERVICE_STATUS_HANDLE` active while `service_main` executes.
    static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
    /// Pending [`CliArgs`] staged immediately prior to `StartServiceCtrlDispatcherW`.
    static PENDING_CLI: Mutex<Option<CliArgs>> = Mutex::new(None);
    /// Error text captured inside `service_main` so `run_windows_service` propagates diagnostics.
    static SERVICE_ERROR: Mutex<Option<String>> = Mutex::new(None);

    /// Reports `state` to the Windows Service Control Manager when `STATUS_HANDLE` is active.
    fn report_status(state: u32, controls: u32, win32_exit: u32, wait_hint: u32)
    {
        let handle = STATUS_HANDLE.load(Ordering::Acquire);
        if handle == 0
        {
            return;
        }
        let status = ServiceStatus {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: win32_exit,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: if matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING) { 1 } else { 0 },
            dwWaitHint: wait_hint,
        };
        // SAFETY: `handle` came from `RegisterServiceCtrlHandlerExW` and `status` is valid stack POD.
        let _ = unsafe { SetServiceStatus(handle, &raw const status) };
    }

    /// SCM `LPHANDLER_FUNCTION_EX` callback translating stop/shutdown into `quit_flag()`.
    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32
    {
        match control
        {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN =>
            {
                report_status(SERVICE_STOP_PENDING, 0, 0, 5000);
                quit_flag().store(true, Ordering::SeqCst);
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    /// Win32 SCM `ServiceMain` entrypoint invoking [`run_daemon_windows_with_ready`].
    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16)
    {
        let Ok(name_w) = to_utf16_nul(super::WINDOWS_SERVICE_NAME)
        else
        {
            return;
        };
        // SAFETY: `name_w` is NUL-terminated UTF-16 and `service_ctrl_handler` matches Win32 ABI.
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(service_ctrl_handler), std::ptr::null_mut())
        };
        if handle == 0
        {
            return;
        }
        STATUS_HANDLE.store(handle, Ordering::Release);
        report_status(SERVICE_START_PENDING, 0, 0, 5000);

        let cli = PENDING_CLI
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        let outcome = match cli
        {
            Some(args) => run_daemon_windows_with_ready(&args, || {
                report_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0, 0);
            }),
            None => Err(DaemonError::from(std::io::Error::other("missing service CLI arguments"))),
        };

        let exit_code = match outcome
        {
            Ok(()) => 0,
            Err(err) =>
            {
                if let Ok(mut guard) = SERVICE_ERROR.lock()
                {
                    *guard = Some(err.to_string());
                }
                1
            }
        };
        report_status(SERVICE_STOPPED, 0, exit_code, 0);
        STATUS_HANDLE.store(0, Ordering::Release);
    }

    /// Connects the process main thread to Windows SCM dispatcher until service stop completes.
    pub(super) fn run(cli: &CliArgs) -> Result<(), DaemonError>
    {
        if let Ok(mut guard) = PENDING_CLI.lock()
        {
            *guard = Some(cli.clone());
        }
        if let Ok(mut guard) = SERVICE_ERROR.lock()
        {
            *guard = None;
        }
        let name_w = to_utf16_nul(super::WINDOWS_SERVICE_NAME)
            .map_err(|msg| DaemonError::from(std::io::Error::other(msg)))?;
        let table = [
            ServiceTableEntryW { lpServiceName: name_w.as_ptr(), lpServiceProc: Some(service_main) },
            ServiceTableEntryW { lpServiceName: std::ptr::null(), lpServiceProc: None },
        ];
        // SAFETY: `table` is null-terminated with valid `ServiceTableEntryW` pointer lifetime.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0
        {
            return Err(DaemonError::from(std::io::Error::last_os_error()));
        }
        if let Ok(mut guard) = SERVICE_ERROR.lock()
            && let Some(err) = guard.take()
        {
            return Err(DaemonError::from(std::io::Error::other(err)));
        }
        Ok(())
    }
}

/// Runs `zapret-rs daemon` under the Windows Service Control Manager (`--windows-service`).
#[cfg(windows)]
pub(crate) fn run_windows_service(cli: &CliArgs) -> Result<(), DaemonError>
{
    scm::run(cli)
}

/// Rejects `--windows-service` cleanly when invoked on non-Windows hosts.
#[cfg(not(windows))]
pub(crate) fn run_windows_service(_cli: &CliArgs) -> Result<(), String>
{
    Err("--windows-service is only supported on Windows".to_owned())
}
