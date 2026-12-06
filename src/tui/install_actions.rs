//! Host install/uninstall target selection, CLI argument construction, and command previews.

/// Executable and target install-root path inspection for self-lock detection.
use std::path::{Path, PathBuf};
/// Direct Windows hidden self-delete process spawning.
#[cfg(windows)]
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
/// Silent `sudo` executor reused for non-Windows privileged install/uninstall modals.
#[cfg(not(windows))]
use crate::tui::modal::run_sudo_silent;
/// Floating confirmation / password modal reused for Tab 5 Install and Uninstall actions.
use crate::tui::modal::{AuthModal, ModalPurpose};
/// Mutable top-level TUI state updated when opening, cycling, or running host installer modals.
use crate::tui::state::AppState;

/// Target host installation profile selectable inside Tab 5's Install modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostInstallMode
{
    /// Unprivileged user-prefix install under `~/.local` with `--symlinks --no-caps`.
    UserLocal,
    /// System-wide Linux install under `/usr/local` with `setcap cap_net_admin,cap_net_raw+ep`.
    SystemWithCaps,
    /// System-wide Linux install under `/usr/local` plus `/etc/systemd/system/zapret-rs.service`.
    SystemdService,
    /// Windows install plus elevated Scheduled Task (`--task`) for zero-UAC daily runs.
    WindowsTask,
    /// Windows install plus Scheduled Task triggered at user logon (`--task --autostart`).
    WindowsTaskAutostart,
    /// Windows install plus `LocalSystem` Win32 SCM Service (`--service`).
    WindowsService,
    /// Windows install plus automatic-start Win32 SCM Service (`--service --autostart`).
    WindowsServiceAutostart,
}

impl Default for HostInstallMode
{
    /// Selects the host-appropriate default installation profile.
    fn default() -> Self
    {
        Self::default_for_host()
    }
}

/// Shared cyclic selector advancing `current` to the following item in `items`.
fn cycle_in<T: Copy + PartialEq>(current: T, items: &[T]) -> T
{
    let Some(idx) = items
        .iter()
        .position(|&candidate| candidate == current)
    else
    {
        return items[0];
    };
    items[(idx + 1) % items.len()]
}

impl HostInstallMode
{
    /// Ordered Linux install modes cycled by `Tab` in the Install modal.
    pub const LINUX_MODES: &[Self] = &[Self::UserLocal, Self::SystemWithCaps, Self::SystemdService];
    /// Ordered Windows install modes cycled by `Tab` in the Install modal.
    pub const WINDOWS_MODES: &[Self] =
        &[Self::WindowsTask, Self::WindowsTaskAutostart, Self::WindowsService, Self::WindowsServiceAutostart];

    /// Returns the ordered list of modes supported on the compiling target OS.
    pub const fn all_for_host() -> &'static [Self]
    {
        if cfg!(windows) { Self::WINDOWS_MODES } else { Self::LINUX_MODES }
    }

    /// Returns the default install profile for the compiling target OS.
    pub const fn default_for_host() -> Self
    {
        if cfg!(windows) { Self::WindowsTask } else { Self::UserLocal }
    }

    /// Advances to the next mode in `modes` (wrapping cleanly back to the first).
    pub fn next_in(self, modes: &[Self]) -> Self
    {
        cycle_in(self, modes)
    }

    /// Advances to the next install profile supported on the compiling host.
    pub fn next_for_host(self) -> Self
    {
        self.next_in(Self::all_for_host())
    }

    /// Short human-readable label displayed inside the Install modal.
    pub const fn label(self) -> &'static str
    {
        match self
        {
            Self::UserLocal => "User (~/.local, no caps/sudo)",
            Self::SystemWithCaps => "System (/usr/local + setcap)",
            Self::SystemdService => "System + systemd unit (/usr/local)",
            Self::WindowsTask => "Scheduled Task (zero-UAC manual runs)",
            Self::WindowsTaskAutostart => "Scheduled Task + logon autostart",
            Self::WindowsService => "Windows Service (LocalSystem)",
            Self::WindowsServiceAutostart => "Windows Service + boot autostart",
        }
    }

    /// Returns `true` when executing this install profile requires `sudo` or Windows UAC.
    pub const fn needs_elevation(self) -> bool
    {
        !matches!(self, Self::UserLocal)
    }

    /// Builds exact `zapret-rs` subcommand arguments (`["install", ...]`) for this profile.
    pub fn build_args(self) -> Vec<&'static str>
    {
        match self
        {
            Self::UserLocal => vec!["install", "--symlinks", "--no-caps"],
            Self::SystemWithCaps => vec!["install", "--prefix", "/usr/local", "--symlinks"],
            Self::SystemdService => vec!["install", "--prefix", "/usr/local", "--symlinks", "--systemd"],
            Self::WindowsTask => vec!["install", "--task"],
            Self::WindowsTaskAutostart => vec!["install", "--task", "--autostart"],
            Self::WindowsService => vec!["install", "--service"],
            Self::WindowsServiceAutostart => vec!["install", "--service", "--autostart"],
        }
    }

    /// Formats the complete shell-style preview shown inside `AuthModal`.
    pub fn command_preview(self) -> String
    {
        format!(
            "[{}] zapret-rs {}",
            self.label(),
            self.build_args()
                .join(" ")
        )
    }
}

/// Target host uninstallation scope selectable inside Tab 5's Uninstall modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUninstallMode
{
    /// Removes user-local `~/.local` binary, symlinks, and bundled Lua without elevation.
    UserLocal,
    /// Removes `/usr/local` install artifacts and stops/removes `zapret-rs.service` via `sudo`.
    SystemSystemd,
    /// Removes Windows Service, Scheduled Task, WinDivert drivers, and Lua while keeping the active `.exe`.
    RunnerOnlyKeepExe,
    /// Removes service/task, drivers, Lua, and target binary (using post-exit cleanup if self-locked on Windows).
    FullUninstall,
}

impl Default for HostUninstallMode
{
    /// Selects the host-appropriate default uninstallation scope.
    fn default() -> Self
    {
        Self::default_for_host(false)
    }
}

impl HostUninstallMode
{
    /// Ordered Linux uninstall scopes cycled by `Tab` in the Uninstall modal.
    pub const LINUX_MODES: &[Self] = &[Self::UserLocal, Self::SystemSystemd];
    /// Ordered Windows uninstall scopes cycled by `Tab` in the Uninstall modal.
    pub const WINDOWS_MODES: &[Self] = &[Self::RunnerOnlyKeepExe, Self::FullUninstall];

    /// Returns the ordered uninstall scopes supported on the compiling host.
    pub const fn all_for_host() -> &'static [Self]
    {
        if cfg!(windows) { Self::WINDOWS_MODES } else { Self::LINUX_MODES }
    }

    /// Selects default uninstall mode based on host OS and whether an installed Windows `.exe` is running.
    pub const fn default_for_host(running_installed: bool) -> Self
    {
        if cfg!(windows)
        {
            if running_installed { Self::RunnerOnlyKeepExe } else { Self::FullUninstall }
        }
        else
        {
            Self::UserLocal
        }
    }

    /// Advances to the next uninstall scope in `modes`.
    pub fn next_in(self, modes: &[Self]) -> Self
    {
        cycle_in(self, modes)
    }

    /// Advances to the next uninstall scope supported on the compiling host.
    pub fn next_for_host(self) -> Self
    {
        self.next_in(Self::all_for_host())
    }

    /// Short human-readable label displayed inside the Uninstall modal.
    pub const fn label(self) -> &'static str
    {
        match self
        {
            Self::UserLocal => "User (~/.local artifacts)",
            Self::SystemSystemd => "System + systemd (/usr/local)",
            Self::RunnerOnlyKeepExe => "Service/Task + Drivers + Lua (keep active .exe)",
            Self::FullUninstall => "Full Uninstall (service/task + drivers + .exe)",
        }
    }

    /// Returns `true` when executing this uninstall scope requires `sudo` or Windows UAC.
    pub const fn needs_elevation(self) -> bool
    {
        !matches!(self, Self::UserLocal)
    }

    /// Builds exact `zapret-rs` subcommand arguments for this uninstall scope (`is_windows` parameterized for tests).
    pub fn build_args_for(self, is_windows: bool) -> Vec<&'static str>
    {
        match self
        {
            Self::UserLocal => vec!["uninstall"],
            Self::SystemSystemd => vec!["uninstall", "--prefix", "/usr/local", "--systemd"],
            Self::RunnerOnlyKeepExe => vec!["uninstall", "--task", "--service", "--keep-bin"],
            Self::FullUninstall =>
            {
                if is_windows { vec!["uninstall", "--task", "--service"] } else { vec!["uninstall"] }
            }
        }
    }

    /// Builds exact `zapret-rs` subcommand arguments for the compiling host OS.
    pub fn build_args(self) -> Vec<&'static str>
    {
        self.build_args_for(cfg!(windows))
    }

    /// Formats the complete command preview shown inside the Uninstall modal.
    pub fn command_preview_for(self, is_windows: bool, self_locked: bool) -> String
    {
        let args = self
            .build_args_for(is_windows)
            .join(" ");
        if is_windows && self_locked && self == Self::FullUninstall
        {
            format!("[{}] zapret-rs {args} (+ post-exit .exe cleanup)", self.label())
        }
        else
        {
            format!("[{}] zapret-rs {args}", self.label())
        }
    }

    /// Formats the command preview for the compiling host OS.
    pub fn command_preview(self, self_locked: bool) -> String
    {
        self.command_preview_for(cfg!(windows), self_locked)
    }
}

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
    /// Opens the centered Tab 5 Host Install modal initialized from `self.status.install_mode`.
    pub fn open_install_modal(&mut self)
    {
        let mode = self
            .status
            .install_mode;
        let preview = mode.command_preview();
        let needs_pw = modal_needs_password(mode.needs_elevation());
        self.modal = Some(AuthModal::with_password_prompt(ModalPurpose::InstallHost, preview, needs_pw));
    }

    /// Opens the centered Tab 5 Host Uninstall modal initialized from `self.status.uninstall_mode`.
    pub fn open_uninstall_modal(&mut self)
    {
        let mode = self
            .status
            .uninstall_mode;
        let self_locked = running_from_installed_bin_current_host();
        let preview = mode.command_preview(self_locked);
        let needs_pw = modal_needs_password(mode.needs_elevation());
        self.modal = Some(AuthModal::with_password_prompt(ModalPurpose::UninstallHost, preview, needs_pw));
    }

    /// Advances the active Install/Uninstall target mode (`Tab`) and refreshes the modal preview cleanly.
    pub(crate) fn cycle_host_modal_mode(&mut self, purpose: ModalPurpose)
    {
        let (preview, needs_pw) = match purpose
        {
            ModalPurpose::InstallHost =>
            {
                let next = self
                    .status
                    .install_mode
                    .next_for_host();
                self.status
                    .install_mode = next;
                (next.command_preview(), modal_needs_password(next.needs_elevation()))
            }
            ModalPurpose::UninstallHost =>
            {
                let next = self
                    .status
                    .uninstall_mode
                    .next_for_host();
                self.status
                    .uninstall_mode = next;
                let locked = running_from_installed_bin_current_host();
                (next.command_preview(locked), modal_needs_password(next.needs_elevation()))
            }
            _ => return,
        };
        if let Some(modal) = self
            .modal
            .as_mut()
        {
            modal.command_preview = preview;
            modal.needs_password = needs_pw;
            if !needs_pw
            {
                let _ = modal.take_password();
            }
        }
    }

    /// Synchronizes an open Install/Uninstall checklist `AuthModal` with current `status` options.
    pub(crate) fn sync_host_modal_from_opts(&mut self, purpose: ModalPurpose)
    {
        let (rows, selected, preview, needs_pw) = match purpose
        {
            ModalPurpose::InstallHost =>
            {
                let o = self
                    .status
                    .install_opts;
                (
                    o.rows(),
                    o.selected_row,
                    o.command_preview_for(cfg!(windows)),
                    modal_needs_password(o.needs_elevation()),
                )
            }
            ModalPurpose::UninstallHost =>
            {
                let o = self
                    .status
                    .uninstall_opts;
                let locked = running_from_installed_bin_current_host();
                (
                    o.rows(),
                    o.selected_row,
                    o.command_preview_for(cfg!(windows), locked),
                    modal_needs_password(o.needs_elevation()),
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
            let mode = state
                .status
                .install_mode;
            let args = mode.build_args();
            let detail = run_install_subcommand(&exe, &args, mode.needs_elevation(), already_priv, password)?;
            Ok(HostModalOutcome {
                banner: format!("Install complete ({}): {detail}", mode.label()),
                exit_for_self_delete: false,
            })
        }
        ModalPurpose::UninstallHost =>
        {
            let mode = state
                .status
                .uninstall_mode;
            let self_locked_win = cfg!(windows)
                && mode == HostUninstallMode::FullUninstall
                && running_from_installed_bin_current_host();
            let args: Vec<&str> = if self_locked_win
            {
                vec!["uninstall", "--task", "--service", "--keep-bin"]
            }
            else
            {
                mode.build_args()
            };
            let detail = run_install_subcommand(&exe, &args, mode.needs_elevation(), already_priv, password)?;
            if self_locked_win
            {
                schedule_windows_self_delete(&exe)?;
                return Ok(HostModalOutcome {
                    banner: "Uninstalled services and drivers; exiting for .exe cleanup.".to_owned(),
                    exit_for_self_delete: true,
                });
            }
            Ok(HostModalOutcome {
                banner: format!("Uninstall complete ({}): {detail}", mode.label()),
                exit_for_self_delete: false,
            })
        }
        _ => Err("unsupported modal operation".to_owned()),
    }
}
