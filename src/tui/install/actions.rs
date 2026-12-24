//! Host install/uninstall modal synchronization, self-lock detection, and elevated command execution.

/// Standard I/O pipe writing for silent `sudo -S` password delivery.
use std::io::Write as _;
/// Executable and target install-root path inspection for self-lock detection.
use std::path::{Path, PathBuf};
/// Subprocess spawning for silent `sudo` and Windows hidden self-delete execution.
use std::process::{Command, Stdio};

/// Effective UID helper reused for Linux root detection.
use crate::runtime::current_uid_or_zero;
/// Trusted Windows UAC elevation launcher for `--task`, `--service`, and `WinDivert` cleanup.
#[cfg(windows)]
use crate::runtime::spawn_elevated_windows;
/// Shared captured subprocess execution helper reused from OS DNS utilities.
use crate::tools::dns::capture_command_output;
/// Operator home directory resolution shared with [`crate::tools::installer`].
use crate::tools::strat::interactive::resolve_user_home;
/// `sudo -n` credential probe reused for Linux privileged install/uninstall modals.
use crate::tools::sudo_needs_password;
/// Floating confirmation / password modal reused for Tab 5 Install and Uninstall actions.
use crate::tui::modals::auth::{AuthModal, ModalPurpose};
/// Mutable top-level TUI state updated when opening, cycling, or running host installer modals.
use crate::tui::state::AppState;

/// Checks if two paths refer to the same file via canonicalization, falling back to normalized comparison.
fn same_binary_path(lhs: &Path, rhs: &Path, case_insensitive: bool) -> bool
{
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(lhs), std::fs::canonicalize(rhs))
    {
        return a == b;
    }
    if case_insensitive
    {
        let a = lhs
            .to_string_lossy()
            .replace('\\', "/");
        let b = rhs
            .to_string_lossy()
            .replace('\\', "/");
        return a.eq_ignore_ascii_case(&b);
    }
    lhs == rhs
}

/// Returns `true` when `exe` points to a standard installed binary location (`~/.local/bin` or `/usr/local/bin`).
pub fn is_running_from_installed_bin(exe: &Path, is_windows: bool, user_home: Option<&Path>) -> bool
{
    let bin_name = if is_windows { "zapret-rs.exe" } else { "zapret-rs" };
    if let Some(home) = user_home
    {
        let user_bin: PathBuf = home
            .join(".local")
            .join("bin")
            .join(bin_name);
        if same_binary_path(exe, &user_bin, is_windows)
        {
            return true;
        }
    }
    !is_windows && same_binary_path(exe, Path::new("/usr/local/bin/zapret-rs"), false)
}

/// Detects whether the current running process was launched from the user/system install target path.
pub fn running_from_installed_bin_current_host() -> bool
{
    let Ok(exe) = std::env::current_exe()
    else
    {
        return false;
    };
    let home = resolve_user_home();
    is_running_from_installed_bin(&exe, cfg!(windows), home.as_deref())
}

/// Computes `sudo` password prompt requirement for `needs_elevation` on the current host.
pub fn modal_needs_password(needs_elevation: bool) -> bool
{
    cfg!(not(windows)) && needs_elevation && sudo_needs_password()
}

impl AppState
{
    /// Opens and synchronizes the centered Tab 5 modal for `purpose` (`InstallHost` or `UninstallHost`).
    fn open_host_modal(&mut self, purpose: ModalPurpose)
    {
        self.modal = Some(AuthModal::with_options(purpose, String::new(), false, Vec::new(), 0));
        self.sync_host_modal_from_opts(purpose);
    }

    /// Opens the centered Tab 5 Host Install modal initialized from `self.status.install_opts`.
    pub fn open_install_modal(&mut self)
    {
        self.open_host_modal(ModalPurpose::InstallHost);
    }

    /// Opens the centered Tab 5 Host Uninstall modal initialized from `self.status.uninstall_opts`.
    pub fn open_uninstall_modal(&mut self)
    {
        self.open_host_modal(ModalPurpose::UninstallHost);
    }

    /// Synchronizes an open Install/Uninstall checklist `AuthModal` with current `status` options.
    pub(crate) fn sync_host_modal_from_opts(&mut self, purpose: ModalPurpose)
    {
        let (rows, selected, preview, needs_elev, needs_pw) = match purpose
        {
            ModalPurpose::InstallHost =>
            {
                let o = self
                    .status
                    .install_opts;
                let elev = o.needs_elevation();
                (
                    o.rows(),
                    o.selected_row,
                    o.command_preview_for(cfg!(windows)),
                    elev,
                    modal_needs_password(elev),
                )
            }
            ModalPurpose::UninstallHost =>
            {
                let o = self
                    .status
                    .uninstall_opts;
                let locked = running_from_installed_bin_current_host();
                let elev = o.needs_elevation();
                (
                    o.rows(),
                    o.selected_row,
                    o.command_preview_for(cfg!(windows), locked),
                    elev,
                    modal_needs_password(elev),
                )
            }
            _ => return,
        };
        if let Some(modal) = self
            .modal
            .as_mut()
        {
            modal.options = rows;
            modal.selected_option = selected;
            modal.command_preview = preview;
            modal.needs_elevation = needs_elev;
            modal.needs_password = needs_pw;
            if !needs_pw
            {
                modal.checklist_focus = true;
                let _ = modal.take_password();
            }
        }
    }

    /// Moves the highlighted option cursor inside an open Install/Uninstall checklist modal.
    pub(crate) fn step_host_modal_option(&mut self, purpose: ModalPurpose, delta: isize)
    {
        match purpose
        {
            ModalPurpose::InstallHost => self
                .status
                .install_opts
                .step_cursor(delta),
            ModalPurpose::UninstallHost => self
                .status
                .uninstall_opts
                .step_cursor(delta),
            _ => return,
        }
        self.sync_host_modal_from_opts(purpose);
    }

    /// Toggles the selected or clicked option row inside an open Install/Uninstall checklist modal.
    pub(crate) fn toggle_host_modal_option(&mut self, purpose: ModalPurpose, row_override: Option<usize>)
    {
        match purpose
        {
            ModalPurpose::InstallHost => self
                .status
                .install_opts
                .toggle_at(row_override, cfg!(windows)),
            ModalPurpose::UninstallHost => self
                .status
                .uninstall_opts
                .toggle_at(row_override, cfg!(windows)),
            _ => return,
        }
        if let Some(modal) = self
            .modal
            .as_mut()
        {
            modal.checklist_focus = true;
            modal.error = None;
        }
        self.sync_host_modal_from_opts(purpose);
    }
}

/// Validates that `exe` resolves to a regular non-symlink binary path before execution.
fn validate_regular_exe(exe: &Path) -> Result<PathBuf, String>
{
    let meta = std::fs::symlink_metadata(exe)
        .map_err(|err| format!("cannot inspect executable '{}': {err}", exe.display()))?;
    if meta
        .file_type()
        .is_symlink()
        || !meta
            .file_type()
            .is_file()
    {
        return Err(format!("refusing symlink or non-file executable '{}'", exe.display()));
    }
    std::fs::canonicalize(exe)
        .map_err(|err| format!("cannot canonicalize executable '{}': {err}", exe.display()))
}

/// Executes `exe` directly with `args`, returning the final summary line or the first error line.
fn run_direct_capture(exe: &Path, args: &[&str]) -> Result<String, String>
{
    let output = capture_command_output(exe.as_os_str(), args)?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output
        .status
        .success()
    {
        let summary = stdout
            .lines()
            .rev()
            .find(|line| {
                !line
                    .trim()
                    .is_empty()
            })
            .unwrap_or("completed")
            .trim()
            .to_owned();
        return Ok(summary);
    }
    let detail = stderr
        .lines()
        .chain(stdout.lines())
        .find(|line| {
            !line
                .trim()
                .is_empty()
        })
        .unwrap_or("installer command failed")
        .trim()
        .to_owned();
    Err(detail)
}

/// Executes `exe` with `args` cleanly using direct spawn, Linux `sudo`, or Windows UAC elevation.
pub fn run_install_subcommand(
    exe: &Path,
    args: &[&str],
    needs_elevation: bool,
    already_privileged: bool,
    password: Option<&str>,
) -> Result<String, String>
{
    let canon_exe = validate_regular_exe(exe)?;
    if !needs_elevation || already_privileged
    {
        return run_direct_capture(&canon_exe, args);
    }
    #[cfg(windows)]
    {
        let _ = password;
        match spawn_elevated_windows(&canon_exe, args, true, true)?
        {
            Some(0) | None => Ok("elevated operation completed".to_owned()),
            Some(code) => Err(format!("elevated installer exited with code {code}")),
        }
    }
    #[cfg(not(windows))]
    {
        let exe_str = canon_exe
            .to_str()
            .ok_or_else(|| "executable path must be valid UTF-8".to_owned())?;
        let mut sudo_args = Vec::with_capacity(args.len() + 2);
        sudo_args.push("--");
        sudo_args.push(exe_str);
        sudo_args.extend_from_slice(args);
        run_sudo_silent(&sudo_args, password)?;
        Ok("completed via sudo".to_owned())
    }
}

/// Runs trusted `sudo` without leaving the alternate screen (`sudo -n` if `password` is `None`, or `sudo -S`).
pub fn run_sudo_silent(args: &[&str], password: Option<&str>) -> Result<(), String>
{
    let sudo_bin = crate::runtime::resolve_trusted_system_bin("sudo")
        .map_err(|err| format!("failed to locate trusted sudo: {err}"))?;
    let mut cmd = Command::new(sudo_bin);
    if password.is_some()
    {
        cmd.args(["-S", "-p", ""])
            .args(args)
            .stdin(Stdio::piped());
    }
    else
    {
        cmd.arg("-n")
            .args(args)
            .stdin(Stdio::null());
    }
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn sudo: {err}"))?;

    if let Some(pw) = password
        && let Some(mut stdin) = child
            .stdin
            .take()
    {
        let _ = stdin.write_all(pw.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for sudo: {err}"))?;
    if output
        .status
        .success()
    {
        Ok(())
    }
    else
    {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr
            .lines()
            .find(|l| {
                !l.trim()
                    .is_empty()
            })
            .unwrap_or("authentication failed");
        Err(first
            .trim()
            .to_owned())
    }
}

/// Runs the active Tab 5 Install or Uninstall modal command using current state configuration.
pub(crate) struct HostModalOutcome
{
    /// Status banner text reported in the footer on completion.
    pub(crate) banner: String,
    /// When `true`, exit the TUI cleanly so a scheduled Windows self-delete helper can remove the `.exe`.
    pub(crate) exit_for_self_delete: bool,
}

/// Verifies no scan, restart, speed job, or remote daemon blocks uninstall, stopping any local daemon cleanly.
pub fn prepare_host_uninstall<F>(
    conflict: Option<&str>,
    has_local_daemon: bool,
    has_remote_daemon: bool,
    mut stop_local: F,
) -> Result<(), String>
where
    F: FnMut(),
{
    if let Some(reason) = conflict
    {
        return Err(reason.to_owned());
    }
    if has_remote_daemon
    {
        return Err("Stop or detach the attached remote daemon on Tab 2 first.".to_owned());
    }
    if has_local_daemon
    {
        stop_local();
    }
    Ok(())
}

/// Validates and builds `cmd.exe` parameters to delete `exe` shortly after TUI process exit on Windows.
pub fn build_windows_self_delete_args(exe: &Path) -> Result<String, String>
{
    if !exe.is_absolute()
    {
        return Err("self-delete executable path must be absolute".to_owned());
    }
    let text = exe
        .to_str()
        .ok_or_else(|| "executable path must be valid UTF-8".to_owned())?;
    let forbidden = |ch: char| ch.is_control() || matches!(ch, '"' | '&' | '|' | '>' | '<' | '%' | '^');
    if text
        .chars()
        .any(forbidden)
    {
        return Err("refusing self-delete path with unsafe shell characters".to_owned());
    }
    Ok(format!("/C ping 127.0.0.1 -n 2 > NUL & del /F /Q \"{text}\""))
}

/// Spawns a detached hidden `cmd.exe` cleanup process to remove `exe` after the TUI releases file locks.
#[cfg(windows)]
fn schedule_windows_self_delete(exe: &Path) -> Result<(), String>
{
    /// Windows process creation flag hiding console window for detached post-exit cleanup.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    /// Windows raw command-line extension avoiding MSVCRT double-quote re-escaping on `cmd /C`.
    use std::os::windows::process::CommandExt as _;

    let cmdline = build_windows_self_delete_args(exe)?;
    let cmd_bin = crate::tools::installer_win::resolve_windows_system32_bin("cmd.exe");
    Command::new(cmd_bin)
        .raw_arg(&cmdline)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to schedule post-exit cleanup: {err}"))?;
    Ok(())
}

/// Stub non-Windows fallback rejecting Windows-only detached binary self-deletion.
#[cfg(not(windows))]
#[allow(dead_code)]
fn schedule_windows_self_delete(_exe: &Path) -> Result<(), String>
{
    Err("post-exit binary cleanup is only supported on Windows".to_owned())
}

/// Runs the active Tab 5 Install or Uninstall modal command using current state configuration.
pub(crate) fn execute_host_modal(
    state: &AppState,
    purpose: ModalPurpose,
    password: Option<&str>,
) -> Result<HostModalOutcome, String>
{
    let exe = std::env::current_exe().map_err(|err| format!("cannot locate running executable: {err}"))?;
    let already_priv = if cfg!(windows)
    {
        state
            .status
            .has_net_caps
    }
    else
    {
        current_uid_or_zero() == 0
    };
    match purpose
    {
        ModalPurpose::InstallHost =>
        {
            let opts = state
                .status
                .install_opts;
            let args = opts.build_args();
            let detail = run_install_subcommand(&exe, &args, opts.needs_elevation(), already_priv, password)?;
            Ok(HostModalOutcome {
                banner: format!("Install complete ({}): {detail}", opts.summary_label()),
                exit_for_self_delete: false,
            })
        }
        ModalPurpose::UninstallHost =>
        {
            let opts = state
                .status
                .uninstall_opts;
            let self_locked_win =
                cfg!(windows) && !opts.keep_bin && running_from_installed_bin_current_host();
            let mut args = opts.build_args();
            if self_locked_win && !args.contains(&"--keep-bin")
            {
                args.push("--keep-bin");
            }
            let detail = run_install_subcommand(&exe, &args, opts.needs_elevation(), already_priv, password)?;
            if self_locked_win
            {
                schedule_windows_self_delete(&exe)?;
                return Ok(HostModalOutcome {
                    banner: "Uninstalled services and drivers; exiting for .exe cleanup.".to_owned(),
                    exit_for_self_delete: true,
                });
            }
            Ok(HostModalOutcome {
                banner: format!("Uninstall complete ({}): {detail}", opts.summary_label()),
                exit_for_self_delete: false,
            })
        }
        _ => Err("unsupported modal operation".to_owned()),
    }
}
