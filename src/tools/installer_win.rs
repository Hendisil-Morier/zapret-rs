//! Windows host integration: `WinDivert` driver cleanup and Scheduled Task (`schtasks.exe`) helpers.

/// Embedded XML schema constant cleanly declaring UTF-8 Task Scheduler task XML.
use std::ffi::OsStr;
/// Writing temporary Task Scheduler XML descriptors safely before `schtasks /Create`.
#[cfg(windows)]
use std::fs::{self, OpenOptions};
/// Writing XML payload bytes to disk on Windows.
#[cfg(windows)]
use std::io::Write as _;
/// Target executable, config, and socket path construction and validation.
use std::path::Path;
/// Path buffer returned for `%ProgramData%\zapret-rs\nfqws2.toml` and System32 tool lookup on Windows.
#[cfg(windows)]
use std::path::PathBuf;

/// System-wide Windows Service rendezvous socket path resolver (`%ProgramData%\zapret-rs\control.sock`).
#[cfg(windows)]
use crate::control::default_windows_system_control_socket_path;
/// Spawns elevated Win32 child commands cleanly when a service start requires UAC.
#[cfg(windows)]
use crate::runtime::spawn_elevated_windows;
/// Escapes command-line arguments and binary paths for Windows Task Scheduler and `sc.exe`.
use crate::runtime::{format_windows_params, quote_windows_arg};
/// Canonical Windows Service name used when creating, starting, or removing the SCM service.
#[cfg(windows)]
use crate::tools::daemon::win_service::WINDOWS_SERVICE_NAME;
/// SCM `--config` and `--control-socket` CLI builder shared across platforms.
use crate::tools::daemon::win_service::build_windows_service_daemon_args;

/// Fixed WinDivert kernel driver service names registered by `WinDivert.dll` on Windows.
pub const WINDIVERT_SERVICE_NAMES: &[&str] = &["WinDivert", "WinDivert1.4"];
/// Windows Task Scheduler task name registered by `zapret-rs install --task`.
pub const WINDOWS_TASK_NAME: &str = "zapret-rs";

/// Parsed Windows Service Control Manager (`sc.exe query`) state for service/driver checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScServiceState
{
    /// Service is absent from SCM (`ERROR_SERVICE_DOES_NOT_EXIST` / `1060`).
    Missing,
    /// Service is registered and completely stopped (`1  STOPPED`).
    Stopped,
    /// Stop was requested and handles are draining (`3  STOP_PENDING`).
    StopPending,
    /// Service or driver is currently active (`4  RUNNING`).
    Running,
    /// Transitional or unrecognized non-stopped state.
    Other,
}

/// Extracts a localized numeric `STATE` code from a non-`TYPE`, non-hex `sc.exe query` line.
fn parse_sc_numeric_state_line(line: &str) -> Option<ScServiceState>
{
    if line.contains("TYPE") || line.contains("DRIVER") || line.contains("PROCESS") || line.contains("0x")
    {
        return None;
    }
    let (_, rhs) = line.split_once(':')?;
    match rhs
        .split_whitespace()
        .next()?
    {
        "1" => Some(ScServiceState::Stopped),
        "3" => Some(ScServiceState::StopPending),
        "4" => Some(ScServiceState::Running),
        _ => None,
    }
}

/// Parses combined `sc.exe query` output using keywords and locale-independent numeric `STATE` codes.
pub fn parse_sc_query_state(output: &str) -> ScServiceState
{
    if output.contains("1060") || output.contains("does not exist")
    {
        return ScServiceState::Missing;
    }
    if output.contains("STOP_PENDING")
    {
        return ScServiceState::StopPending;
    }
    if output.contains("STOPPED")
    {
        return ScServiceState::Stopped;
    }
    if output.contains("RUNNING")
    {
        return ScServiceState::Running;
    }
    output
        .lines()
        .find_map(parse_sc_numeric_state_line)
        .unwrap_or(ScServiceState::Other)
}

/// Parsed outcome of invoking `sc.exe start <service>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScStartOutcome
{
    /// Service started or is already running (`ERROR_SERVICE_ALREADY_RUNNING` / `1056`).
    Started,
    /// Caller lacks permission to start the service without UAC (`5:` / `Access is denied`).
    AccessDenied,
    /// Other failure diagnostic returned by `sc.exe`.
    Failed(String),
}

/// Classifies combined `sc.exe start` exit status and output cleanly.
pub fn parse_sc_start_result(ok: bool, output: &str) -> ScStartOutcome
{
    if ok || output.contains("1056")
    {
        return ScStartOutcome::Started;
    }
    if output.contains("5:") || output.contains("Access is denied")
    {
        return ScStartOutcome::AccessDenied;
    }
    ScStartOutcome::Failed(
        output
            .trim()
            .to_owned(),
    )
}

/// Returns `true` when `schtasks /Query /TN ...` indicates the named task is registered.
pub fn parse_schtasks_query_exists(ok: bool, output: &str) -> bool
{
    if !ok
    {
        return false;
    }
    let lower = output.to_ascii_lowercase();
    !lower.contains("error:") && !lower.contains("cannot find") && !lower.contains("does not exist")
}

/// Returns `true` for Unix or Windows drive/UNC absolute paths cross-platform for tests.
fn is_absolute_host_path(path: &Path) -> bool
{
    if path.is_absolute()
    {
        return true;
    }
    let raw = path
        .to_string_lossy()
        .replace('/', "\\");
    let bytes = raw.as_bytes();
    let has_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    has_drive || raw.starts_with("\\\\")
}

/// Rejects ASCII control characters and escapes `&`, `<`, `>`, `"`, and `'` for XML text.
fn xml_escape(raw: &str) -> Result<String, String>
{
    if raw
        .chars()
        .any(char::is_control)
    {
        return Err("Windows task XML fields cannot contain control characters".to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars()
    {
        match ch
        {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// Renders a Windows Task Scheduler XML definition running `zapret-rs daemon` with `HighestAvailable`.
pub fn try_render_windows_task_xml(
    bin_path: &Path,
    config_path: &Path,
    socket_path: &Path,
    autostart: bool,
) -> Result<String, String>
{
    if !is_absolute_host_path(bin_path)
        || !is_absolute_host_path(config_path)
        || !is_absolute_host_path(socket_path)
    {
        return Err("Windows task executable, config, and socket paths must be absolute".to_owned());
    }
    let cmd = xml_escape(
        bin_path
            .to_str()
            .ok_or_else(|| "Windows task binary path must be UTF-8".to_owned())?,
    )?;
    let args = format_windows_params([
        OsStr::new("daemon"),
        OsStr::new("--config"),
        config_path.as_os_str(),
        OsStr::new("--control-socket"),
        socket_path.as_os_str(),
    ])?;
    let args_xml = xml_escape(&args)?;
    let triggers = if autostart
    {
        "  <Triggers>\r\n    <LogonTrigger>\r\n      <Enabled>true</Enabled>\r\n    </LogonTrigger>\r\n  </Triggers>\r\n"
    }
    else
    {
        "  <Triggers />\r\n"
    };
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
         {triggers}\
         \x20 <Principals>\r\n\
         \x20   <Principal id=\"Author\">\r\n\
         \x20     <LogonType>InteractiveToken</LogonType>\r\n\
         \x20     <RunLevel>HighestAvailable</RunLevel>\r\n\
         \x20   </Principal>\r\n\
         \x20 </Principals>\r\n\
         \x20 <Settings>\r\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
         \x20   <AllowHardTerminate>true</AllowHardTerminate>\r\n\
         \x20   <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
         \x20   <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
         \x20 </Settings>\r\n\
         \x20 <Actions Context=\"Author\">\r\n\
         \x20   <Exec>\r\n\
         \x20     <Command>{cmd}</Command>\r\n\
         \x20     <Arguments>{args_xml}</Arguments>\r\n\
         \x20   </Exec>\r\n\
         \x20 </Actions>\r\n\
         </Task>\r\n"
    ))
}

/// Resolves trusted `%SystemRoot%\System32\<tool>` path on Windows without relying on `PATH`.
#[cfg(windows)]
pub(crate) fn resolve_windows_system32_bin(tool_name: &str) -> PathBuf
{
    if let Some(root) = std::env::var_os("SystemRoot")
    {
        let candidate = Path::new(&root)
            .join("System32")
            .join(tool_name);
        if candidate.is_file()
        {
            return candidate;
        }
    }
    let fallback = Path::new(r"C:\Windows\System32").join(tool_name);
    if fallback.is_file() { fallback } else { PathBuf::from(tool_name) }
}

/// Executes a trusted System32 binary with `args`, returning `(success, combined_stdout_stderr)`.
#[cfg(windows)]
pub(crate) fn run_system_tool_capture(bin: &Path, args: &[&str]) -> Result<(bool, String), String>
{
    let out = std::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| format!("failed to run {}: {err}", bin.display()))?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((
        out.status
            .success(),
        text,
    ))
}

/// Ensures a valid starter `nfqws2.toml` exists at `cfg_path` before service/task creation.
#[cfg(windows)]
pub(crate) fn ensure_seed_nfqws2_config(cfg_path: &Path) -> Result<(), String>
{
    if cfg_path.exists()
    {
        return Ok(());
    }
    if let Some(parent) = cfg_path.parent()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create '{}': {err}", parent.display()))?;
    }
    let starter = "# Generated by zapret-rs install\nqnum = 200\ncontrol_socket = true\n";
    fs::write(cfg_path, starter).map_err(|err| format!("failed to write '{}': {err}", cfg_path.display()))
}

/// Creates a uniquely named Task Scheduler XML temp file exclusively (`create_new(true)`).
#[cfg(windows)]
fn create_unique_task_xml(xml: &str) -> Result<PathBuf, String>
{
    let pid = std::process::id();
    let base_dir = std::env::temp_dir();
    for attempt in 0..16u32
    {
        let nonce: u64 = rand::random();
        let tmp_path = base_dir.join(format!("zapret-rs-task-{pid}-{nonce:016x}-{attempt}.xml"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(mut file) =>
            {
                if let Err(err) = file.write_all(xml.as_bytes())
                {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("failed to write task XML '{}': {err}", tmp_path.display()));
                }
                return Ok(tmp_path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("failed to create task XML '{}': {err}", tmp_path.display())),
        }
    }
    Err("failed to allocate unique temporary task XML path".to_owned())
}

/// Registers (or replaces) the `zapret-rs` Windows Scheduled Task under the installing user account.
#[cfg(windows)]
pub(crate) fn install_windows_task(
    bin_path: &Path,
    config_path: &Path,
    socket_path: &Path,
    autostart: bool,
) -> Result<(), String>
{
    ensure_seed_nfqws2_config(config_path)?;
    let xml = try_render_windows_task_xml(bin_path, config_path, socket_path, autostart)?;
    let tmp_path = create_unique_task_xml(&xml)?;
    let schtasks = resolve_windows_system32_bin("schtasks.exe");
    let xml_arg = tmp_path
        .to_str()
        .ok_or_else(|| "temporary task XML path is non-UTF-8".to_owned())?;
    let res =
        run_system_tool_capture(&schtasks, &["/Create", "/TN", WINDOWS_TASK_NAME, "/XML", xml_arg, "/F"]);
    let _ = fs::remove_file(&tmp_path);
    let (ok, out) = res?;
    if !ok
    {
        return Err(format!(
            "schtasks /Create failed (Administrator privileges required once to register HighestAvailable task): {}",
            out.trim()
        ));
    }
    println!("Installed task:   {WINDOWS_TASK_NAME}");
    Ok(())
}

/// Ends and deletes the `zapret-rs` Scheduled Task on Windows if registered.
#[cfg(windows)]
pub(crate) fn uninstall_windows_task() -> Result<(), String>
{
    let schtasks = resolve_windows_system32_bin("schtasks.exe");
    let (exists_ok, exists_out) = run_system_tool_capture(&schtasks, &["/Query", "/TN", WINDOWS_TASK_NAME])?;
    if !parse_schtasks_query_exists(exists_ok, &exists_out)
    {
        return Ok(());
    }
    let _ = run_system_tool_capture(&schtasks, &["/End", "/TN", WINDOWS_TASK_NAME]);
    let (del_ok, del_out) = run_system_tool_capture(&schtasks, &["/Delete", "/TN", WINDOWS_TASK_NAME, "/F"])?;
    if !del_ok
    {
        return Err(format!("failed to delete scheduled task '{WINDOWS_TASK_NAME}': {}", del_out.trim()));
    }
    println!("Removed task:     {WINDOWS_TASK_NAME}");
    Ok(())
}

/// Validates and builds the full quoted `sc.exe create ... binPath=` command line for `--service`.
pub fn try_build_windows_service_binpath(
    bin_path: &Path,
    config_path: &Path,
    socket_path: &Path,
) -> Result<String, String>
{
    if !is_absolute_host_path(bin_path)
        || !is_absolute_host_path(config_path)
        || !is_absolute_host_path(socket_path)
    {
        return Err("Windows service executable, config, and socket paths must be absolute".to_owned());
    }
    let bin_str = bin_path
        .to_str()
        .ok_or_else(|| "Windows service binary path must be UTF-8".to_owned())?;
    if bin_str
        .chars()
        .any(char::is_control)
        || config_path
            .to_string_lossy()
            .chars()
            .any(char::is_control)
        || socket_path
            .to_string_lossy()
            .chars()
            .any(char::is_control)
    {
        return Err("Windows service paths cannot contain control characters".to_owned());
    }
    let exe_arg = quote_windows_arg(bin_path.as_os_str())?;
    let exe_quoted = if exe_arg.starts_with('"') { exe_arg } else { format!("\"{exe_arg}\"") };
    let daemon_args = build_windows_service_daemon_args(config_path, socket_path)?;
    let tail = format_windows_params(daemon_args)?;
    Ok(format!("{exe_quoted} {tail}"))
}

/// Resolves `%ProgramData%\zapret-rs\nfqws2.toml` used by the `LocalSystem` Windows Service.
#[cfg(windows)]
pub(crate) fn default_windows_service_config_path() -> PathBuf
{
    default_windows_system_control_socket_path().with_file_name("nfqws2.toml")
}

/// Queries, stops (polling `STOP_PENDING`), and deletes `svc` via `sc.exe`. Returns `true` if deleted.
#[cfg(windows)]
fn stop_and_delete_sc_service(sc_bin: &Path, svc: &str, busy_err: &str) -> Result<bool, String>
{
    let (ok, query_out) = run_system_tool_capture(sc_bin, &["query", svc])?;
    let mut state = parse_sc_query_state(&query_out);
    if state == ScServiceState::Missing || (!ok && query_out.contains("1060"))
    {
        return Ok(false);
    }
    if state != ScServiceState::Stopped
    {
        let (_, stop_out) = run_system_tool_capture(sc_bin, &["stop", svc])?;
        if stop_out.contains("5:") || stop_out.contains("Access is denied")
        {
            return Err(format!(
                "cannot stop '{svc}' service (Administrator privileges required): {}",
                stop_out.trim()
            ));
        }
        for _ in 0..25
        {
            let (_, poll_out) = run_system_tool_capture(sc_bin, &["query", svc])?;
            state = parse_sc_query_state(&poll_out);
            if matches!(state, ScServiceState::Stopped | ScServiceState::Missing)
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    if matches!(state, ScServiceState::StopPending | ScServiceState::Running)
    {
        return Err(busy_err.to_owned());
    }
    let (del_ok, del_out) = run_system_tool_capture(sc_bin, &["delete", svc])?;
    if !del_ok && !del_out.contains("1060") && !del_out.contains("1072")
    {
        return Err(format!("failed to delete '{svc}' service: {}", del_out.trim()));
    }
    Ok(true)
}

/// Registers (or replaces) the native `zapret-rs` Windows SCM service running as `LocalSystem`.
#[cfg(windows)]
pub(crate) fn install_windows_service(
    bin_path: &Path,
    user_config_path: &Path,
    autostart: bool,
) -> Result<(), String>
{
    let svc_cfg = default_windows_service_config_path();
    let svc_sock = default_windows_system_control_socket_path();
    if !svc_cfg.exists()
    {
        if user_config_path.is_file()
        {
            if let Some(parent) = svc_cfg.parent()
            {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("failed to create '{}': {err}", parent.display()))?;
            }
            fs::copy(user_config_path, &svc_cfg)
                .map_err(|err| format!("failed to copy config to '{}': {err}", svc_cfg.display()))?;
        }
        else
        {
            ensure_seed_nfqws2_config(&svc_cfg)?;
        }
    }
    let binpath = try_build_windows_service_binpath(bin_path, &svc_cfg, &svc_sock)?;
    let sc_bin = resolve_windows_system32_bin("sc.exe");
    let _ = stop_and_delete_sc_service(
        &sc_bin,
        WINDOWS_SERVICE_NAME,
        "existing zapret-rs service did not stop cleanly in time",
    )?;
    let start_mode = if autostart { "auto" } else { "demand" };
    let (ok, out) = run_system_tool_capture(
        &sc_bin,
        &[
            "create",
            WINDOWS_SERVICE_NAME,
            "binPath=",
            &binpath,
            "start=",
            start_mode,
            "DisplayName=",
            "zapret-rs DPI bypass daemon",
        ],
    )?;
    if !ok
    {
        return Err(format!(
            "sc create {WINDOWS_SERVICE_NAME} failed (run as Administrator once to install Windows Service): {}",
            out.trim()
        ));
    }
    println!("Installed service: {WINDOWS_SERVICE_NAME} (config: {})", svc_cfg.display());
    Ok(())
}

/// Stops and removes the `zapret-rs` Windows SCM service if present.
#[cfg(windows)]
pub(crate) fn uninstall_windows_service() -> Result<(), String>
{
    let sc_bin = resolve_windows_system32_bin("sc.exe");
    if stop_and_delete_sc_service(
        &sc_bin,
        WINDOWS_SERVICE_NAME,
        "zapret-rs service is still stopping; wait a moment and retry uninstall",
    )?
    {
        println!("Removed service:  {WINDOWS_SERVICE_NAME}");
    }
    Ok(())
}

/// Queries the current SCM state of the `zapret-rs` Windows Service.
#[cfg(windows)]
pub fn query_windows_service_state() -> ScServiceState
{
    let sc_bin = resolve_windows_system32_bin("sc.exe");
    match run_system_tool_capture(&sc_bin, &["query", WINDOWS_SERVICE_NAME])
    {
        Ok((ok, out)) =>
        {
            let st = parse_sc_query_state(&out);
            if !ok && out.contains("1060") { ScServiceState::Missing } else { st }
        }
        Err(_) => ScServiceState::Missing,
    }
}

/// Returns `true` when the `zapret-rs` Windows Scheduled Task is currently registered.
#[cfg(windows)]
pub fn is_windows_task_installed() -> bool
{
    let schtasks = resolve_windows_system32_bin("schtasks.exe");
    matches!(
        run_system_tool_capture(&schtasks, &["/Query", "/TN", WINDOWS_TASK_NAME]),
        Ok((ok, out)) if parse_schtasks_query_exists(ok, &out)
    )
}

/// Starts the installed `zapret-rs` Windows Service (`sc.exe start`), escalating once via UAC if needed.
#[cfg(windows)]
pub fn start_windows_service_detached() -> Result<(), String>
{
    if query_windows_service_state() == ScServiceState::Running
    {
        return Ok(());
    }
    let sc_bin = resolve_windows_system32_bin("sc.exe");
    let (ok, out) = run_system_tool_capture(&sc_bin, &["start", WINDOWS_SERVICE_NAME])?;
    match parse_sc_start_result(ok, &out)
    {
        ScStartOutcome::Started => Ok(()),
        ScStartOutcome::AccessDenied =>
        {
            let code = spawn_elevated_windows(&sc_bin, ["start", WINDOWS_SERVICE_NAME], true, true)?;
            match code
            {
                Some(0) | None => Ok(()),
                Some(err) =>
                {
                    Err(format!("elevated 'sc start {WINDOWS_SERVICE_NAME}' exited with code {err}"))
                }
            }
        }
        ScStartOutcome::Failed(msg) => Err(format!("sc start {WINDOWS_SERVICE_NAME} failed: {msg}")),
    }
}

/// Triggers the installed `zapret-rs` Scheduled Task (`schtasks.exe /Run`) without UAC prompts.
#[cfg(windows)]
pub fn start_windows_task_detached() -> Result<(), String>
{
    let schtasks = resolve_windows_system32_bin("schtasks.exe");
    let (ok, out) = run_system_tool_capture(&schtasks, &["/Run", "/TN", WINDOWS_TASK_NAME])?;
    if !ok
    {
        return Err(format!("schtasks /Run {WINDOWS_TASK_NAME} failed: {}", out.trim()));
    }
    Ok(())
}

/// Stops and removes any active `WinDivert` kernel driver service on Windows so `.sys` files unlock.
#[cfg(windows)]
pub(crate) fn uninstall_windivert_drivers() -> Result<(), String>
{
    let sc_bin = resolve_windows_system32_bin("sc.exe");
    for &svc in WINDIVERT_SERVICE_NAMES
    {
        let busy = format!(
            "WinDivert driver service '{svc}' is still busy (close other packet capture/DPI apps, or reboot to unload WinDivert.sys)"
        );
        if stop_and_delete_sc_service(&sc_bin, svc, &busy)?
        {
            println!("Unloaded driver service: {svc}");
        }
    }
    Ok(())
}
