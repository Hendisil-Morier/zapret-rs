//! Self-installing CLI (`zapret-rs install` / `uninstall`) for binary, bundled Lua, caps, and systemd.

/// Argument forwarding matching multicall CLI runner signatures.
use std::ffi::OsString;
/// Filesystem operations for directory creation, exclusive binary staging, symlink setup, and removal.
use std::fs::{self, OpenOptions};
/// Stream copy between source executable and exclusively created stage file.
use std::io;
/// Unix `O_NOFOLLOW` open flags and executable mode helpers preventing symlink stage races.
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, symlink};
/// Destination prefix and installed binary/share path construction.
use std::path::{Path, PathBuf};
/// Clean exit status reporting.
use std::process::ExitCode;

/// CLI flag parsing for `install` and `uninstall` subcommands.
use clap::Parser;

/// Default control IPC endpoint path passed into Windows Scheduled Task definitions.
#[cfg(windows)]
use crate::control::default_control_socket_path;
/// Shared effective-UID helper consolidated under runtime privileges.
use crate::runtime::current_uid_or_zero;
/// Linux host integration helpers for capabilities and systemd service installation/removal.
#[cfg(target_os = "linux")]
use crate::tools::installer_sys::{apply_net_caps, install_systemd_service, uninstall_systemd_service};
/// Windows Scheduled Task, SCM service, and WinDivert driver cleanup helpers.
#[cfg(windows)]
use crate::tools::installer_win::{
    install_windows_service, install_windows_task, uninstall_windivert_drivers, uninstall_windows_service,
    uninstall_windows_task,
};
/// Bundled Lua script extraction into `<prefix>/share/zapret-rs/lua`.
use crate::tools::lua_bundle::extract_bundled_lua;
/// Shared CLI parse + error-exit runner shared across multicall subcommands.
use crate::tools::multicall::run_parsed_cli;
/// Current invoking user's real home directory resolution (handling `sudo`).
#[cfg(not(windows))]
use crate::tools::strat::interactive::resolve_user_home;
/// Default `nfqws2.toml` path passed into Windows Scheduled Task setup and user home resolution.
#[cfg(windows)]
use crate::tools::strat::interactive::{default_output_config_path, resolve_user_home};

/// Compatibility symlink names optionally linked to `zapret-rs` inside `<prefix>/bin`.
pub const SYMLINK_NAMES: &[&str] = &["nfqws2", "strat_finder", "ip2net", "mdig"];
/// Windows companion WinDivert DLL and kernel driver filenames removed on uninstall.
pub const WINDOWS_DRIVER_ARTIFACTS: &[&str] =
    &["WinDivert.dll", "WinDivert64.sys", "WinDivert.sys", "WinDivert32.sys"];

/// Command-line options for `zapret-rs install`.
#[derive(Debug, Parser)]
#[command(
    name = "zapret-rs install",
    version = env!("CARGO_PKG_VERSION"),
    about = "Install zapret-rs binary, bundled Lua scripts, capabilities, and optional systemd unit"
)]
struct InstallCli
{
    /// Target prefix (`bin/zapret-rs`, `share/zapret-rs/lua`; defaults to `~/.local` or `/usr/local`).
    #[arg(long = "prefix", value_name = "DIR")]
    prefix: Option<PathBuf>,
    /// Create `nfqws2`, `strat_finder`, `ip2net`, and `mdig` compatibility symlinks in `bin/`.
    #[arg(long = "symlinks")]
    symlinks: bool,
    /// Skip `setcap cap_net_admin,cap_net_raw+ep` on the installed binary.
    #[arg(long = "no-caps")]
    no_caps: bool,
    /// Render, install, and enable `/etc/systemd/system/zapret-rs.service`.
    #[arg(long = "systemd")]
    systemd: bool,
    /// Register an elevated Windows Scheduled Task (`zapret-rs`) for zero-UAC daily runs.
    #[arg(long = "task")]
    task: bool,
    /// Register a native `LocalSystem` Windows Service (`zapret-rs`, mutually exclusive with `--task`).
    #[arg(long = "service")]
    service: bool,
    /// Enable logon trigger (`--task`) or automatic boot startup (`--service`).
    #[arg(long = "autostart")]
    autostart: bool,
    /// Override source executable path (defaults to the currently running binary).
    #[arg(long = "source-bin", value_name = "PATH")]
    source_bin: Option<PathBuf>,
}

/// Command-line options for `zapret-rs uninstall`.
#[derive(Debug, Parser)]
#[command(
    name = "zapret-rs uninstall",
    version = env!("CARGO_PKG_VERSION"),
    about = "Remove installed zapret-rs binary, symlinks, bundled Lua scripts, Windows WinDivert driver artifacts, and optional systemd unit"
)]
struct UninstallCli
{
    /// Target prefix used during installation (defaults to matching `~/.local` or `/usr/local`).
    #[arg(long = "prefix", value_name = "DIR")]
    prefix: Option<PathBuf>,
    /// Stop/disable and remove `/etc/systemd/system/zapret-rs.service` if present.
    #[arg(long = "systemd")]
    systemd: bool,
    /// End and delete the Windows Scheduled Task (`zapret-rs`) if present.
    #[arg(long = "task")]
    task: bool,
    /// Stop and delete the Windows Service (`zapret-rs`) if present.
    #[arg(long = "service")]
    service: bool,
    /// Remove services, tasks, drivers, and bundled Lua while keeping the installed executable binary.
    #[arg(long = "keep-bin")]
    keep_bin: bool,
}

/// Returns `true` on Unix when running as `euid == 0` (system install default `/usr/local`).
fn is_privileged_unix_install() -> bool
{
    cfg!(unix) && current_uid_or_zero() == 0
}

/// Chooses the default install prefix (`~/.local` for unprivileged installs, `/usr/local` otherwise).
fn default_install_prefix(prefer_system: bool) -> PathBuf
{
    if prefer_system || is_privileged_unix_install()
    {
        return PathBuf::from("/usr/local");
    }
    resolve_user_home()
        .map(|h| h.join(".local"))
        .unwrap_or_else(|| PathBuf::from("/usr/local"))
}

/// Formats a consistent `"failed to <action> '<path>': <err>"` diagnostic message.
fn path_err(action: &str, path: &Path, err: impl std::fmt::Display) -> String
{
    format!("failed to {action} '{}': {err}", path.display())
}

/// Verifies `dir` is a non-symlink directory (creating it cleanly when absent).
fn ensure_real_dir(dir: &Path) -> Result<(), String>
{
    if let Ok(meta) = fs::symlink_metadata(dir)
    {
        if meta
            .file_type()
            .is_symlink()
            || !meta
                .file_type()
                .is_dir()
        {
            return Err(format!("refusing symlink or non-directory installation path '{}'", dir.display()));
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|err| path_err("create", dir, err))
}

/// Atomically installs executable bytes from `src` to `dst` using `O_CREAT | O_EXCL | O_NOFOLLOW`
/// staging so pre-existing symlinks or stale stage filenames cannot be hijacked.
fn atomic_copy_executable(src: &Path, dst: &Path) -> Result<(), String>
{
    let parent = dst
        .parent()
        .filter(|p| {
            !p.as_os_str()
                .is_empty()
        })
        .ok_or_else(|| format!("invalid target path '{}'", dst.display()))?;
    ensure_real_dir(parent)?;

    let mut src_file = fs::File::open(src).map_err(|err| path_err("open source binary", src, err))?;
    let mut staged = None;
    let mut dst_file = None;
    for attempt in 0..32u32
    {
        let candidate = parent.join(format!(".zapret-rs.stage.{}.{}", std::process::id(), attempt));
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true);
        #[cfg(unix)]
        opts.mode(0o755)
            .custom_flags(libc::O_NOFOLLOW);
        match opts.open(&candidate)
        {
            Ok(file) =>
            {
                staged = Some(candidate);
                dst_file = Some(file);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(path_err("create staged binary", &candidate, err)),
        }
    }
    let (Some(staged_path), Some(mut out_file)) = (staged, dst_file)
    else
    {
        return Err(format!("could not allocate exclusive stage file in '{}'", parent.display()));
    };

    if let Err(err) = io::copy(&mut src_file, &mut out_file)
    {
        let _ = fs::remove_file(&staged_path);
        return Err(format!("failed to copy '{}' to '{}': {err}", src.display(), staged_path.display()));
    }
    #[cfg(unix)]
    if let Err(err) = out_file.set_permissions(fs::Permissions::from_mode(0o755))
    {
        let _ = fs::remove_file(&staged_path);
        return Err(path_err("chmod", &staged_path, err));
    }
    drop(out_file);

    fs::rename(&staged_path, dst).map_err(|err| {
        let _ = fs::remove_file(&staged_path);
        path_err("install binary", dst, err)
    })
}

/// Returns `true` when `link_path` is a symlink targeting `zapret-rs`.
fn symlink_points_to_zapret(link_path: &Path, dst_bin: &Path) -> bool
{
    let Ok(meta) = fs::symlink_metadata(link_path)
    else
    {
        return false;
    };
    if !meta
        .file_type()
        .is_symlink()
    {
        return false;
    }
    fs::read_link(link_path).is_ok_and(|target| {
        target == Path::new("zapret-rs")
            || target == dst_bin
            || target.file_name() == Some(std::ffi::OsStr::new("zapret-rs"))
    })
}

/// Copies companion WinDivert driver artifacts when installing next to a Windows executable.
#[cfg(windows)]
fn copy_windows_driver_artifacts(src_bin: &Path, bin_dir: &Path) -> Result<(), String>
{
    let Some(src_dir) = src_bin.parent()
    else
    {
        return Ok(());
    };
    for artifact in ["WinDivert.dll", "WinDivert64.sys"]
    {
        let src = src_dir.join(artifact);
        if src.is_file()
        {
            let dst = bin_dir.join(artifact);
            if fs::canonicalize(&src).ok() != fs::canonicalize(&dst).ok()
            {
                atomic_copy_executable(&src, &dst)?;
            }
        }
    }
    Ok(())
}

/// Removes regular WinDivert driver files under `dir` (ignoring symlinks) and returns count deleted.
pub fn remove_windows_driver_artifacts(dir: &Path) -> Result<usize, String>
{
    let mut removed = 0usize;
    for artifact in WINDOWS_DRIVER_ARTIFACTS
    {
        let path = dir.join(artifact);
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta
                .file_type()
                .is_symlink()
            && meta
                .file_type()
                .is_file()
        {
            fs::remove_file(&path).map_err(|err| {
                format!(
                    "failed to remove '{}': {err} (close any running program using WinDivert, run as Administrator, or reboot)",
                    path.display()
                )
            })?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Installs `zapret-rs`, bundled Lua scripts, optional symlinks, capabilities, and systemd unit / Windows task.
fn perform_install(cli: &InstallCli) -> Result<(), String>
{
    if cli.task && cli.service
    {
        return Err("--task and --service cannot be used together".to_owned());
    }
    #[cfg(not(windows))]
    if cli.task || cli.service || cli.autostart
    {
        return Err("--task, --service, and --autostart are only supported on Windows".to_owned());
    }
    #[cfg(windows)]
    {
        if cli.systemd
        {
            return Err("--systemd is only supported on Linux".to_owned());
        }
        if cli.symlinks
        {
            return Err(
                "--symlinks requires Unix symlinks; run subcommands via 'zapret-rs <cmd>' on Windows"
                    .to_owned(),
            );
        }
    }
    let prefix = cli
        .prefix
        .clone()
        .unwrap_or_else(|| default_install_prefix(cli.systemd));
    let src_bin = match &cli.source_bin
    {
        Some(path) => path.clone(),
        None => std::env::current_exe().map_err(|err| format!("cannot locate running executable: {err}"))?,
    };
    let bin_dir = prefix.join("bin");
    let main_name = if cfg!(windows) { "zapret-rs.exe" } else { "zapret-rs" };
    let dst_bin = bin_dir.join(main_name);
    let dst_is_symlink = fs::symlink_metadata(&dst_bin).is_ok_and(|meta| {
        meta.file_type()
            .is_symlink()
    });
    if dst_is_symlink || fs::canonicalize(&src_bin).ok() != fs::canonicalize(&dst_bin).ok()
    {
        atomic_copy_executable(&src_bin, &dst_bin)?;
    }

    #[cfg(windows)]
    copy_windows_driver_artifacts(&src_bin, &bin_dir)?;

    let lua_dir = prefix
        .join("share")
        .join("zapret-rs")
        .join("lua");
    ensure_real_dir(&lua_dir)?;
    extract_bundled_lua(&lua_dir)?;

    if cli.symlinks
    {
        #[cfg(unix)]
        for name in SYMLINK_NAMES
        {
            let link = bin_dir.join(name);
            if let Ok(meta) = fs::symlink_metadata(&link)
                && (meta
                    .file_type()
                    .is_symlink()
                    || meta
                        .file_type()
                        .is_file())
            {
                fs::remove_file(&link)
                    .map_err(|err| format!("failed to replace '{}': {err}", link.display()))?;
            }
            symlink("zapret-rs", &link)
                .map_err(|err| format!("failed to create symlink '{}': {err}", link.display()))?;
        }
    }

    #[cfg(target_os = "linux")]
    if !cli.no_caps
    {
        apply_net_caps(&dst_bin)?;
    }

    #[cfg(target_os = "linux")]
    if cli.systemd
    {
        install_systemd_service(&dst_bin)?;
    }

    #[cfg(windows)]
    if cli.service
    {
        install_windows_service(&dst_bin, &default_output_config_path(), cli.autostart)?;
    }
    else if cli.task || cli.autostart
    {
        install_windows_task(
            &dst_bin,
            &default_output_config_path(),
            &default_control_socket_path(),
            cli.autostart,
        )?;
    }

    println!("Installed binary: {}", dst_bin.display());
    println!("Installed Lua:    {}", lua_dir.display());
    if cli.symlinks
    {
        println!("Created symlinks: {}", SYMLINK_NAMES.join(", "));
    }
    Ok(())
}

/// Removes installed files from `prefix` (preserving `~/.config/zapret-rs` and unrelated binaries).
fn perform_uninstall(cli: &UninstallCli) -> Result<(), String>
{
    #[cfg(not(windows))]
    if cli.task || cli.service
    {
        return Err("--task and --service are only supported on Windows".to_owned());
    }
    #[cfg(windows)]
    if cli.systemd
    {
        return Err("--systemd is only supported on Linux".to_owned());
    }
    let main_name = if cfg!(windows) { "zapret-rs.exe" } else { "zapret-rs" };
    let prefix = cli
        .prefix
        .clone()
        .unwrap_or_else(|| {
            let user_prefix = default_install_prefix(false);
            if user_prefix
                .join("bin")
                .join(main_name)
                .exists()
                && !is_privileged_unix_install()
            {
                user_prefix
            }
            else
            {
                default_install_prefix(cli.systemd)
            }
        });
    let bin_dir = prefix.join("bin");
    let main_bin = bin_dir.join(main_name);
    if !cli.keep_bin
        && let Ok(meta) = fs::symlink_metadata(&main_bin)
        && (meta
            .file_type()
            .is_file()
            || meta
                .file_type()
                .is_symlink())
    {
        fs::remove_file(&main_bin)
            .map_err(|err| format!("failed to remove '{}': {err}", main_bin.display()))?;
    }
    if !cli.keep_bin
    {
        for name in SYMLINK_NAMES
        {
            let target = bin_dir.join(name);
            if symlink_points_to_zapret(&target, &main_bin)
            {
                fs::remove_file(&target)
                    .map_err(|err| format!("failed to remove '{}': {err}", target.display()))?;
            }
        }
    }
    let lua_share = prefix
        .join("share")
        .join("zapret-rs");
    if let Ok(meta) = fs::symlink_metadata(&lua_share)
        && !meta
            .file_type()
            .is_symlink()
        && meta
            .file_type()
            .is_dir()
    {
        fs::remove_dir_all(&lua_share)
            .map_err(|err| format!("failed to remove '{}': {err}", lua_share.display()))?;
    }
    #[cfg(target_os = "linux")]
    if cli.systemd
    {
        uninstall_systemd_service()?;
    }
    #[cfg(windows)]
    {
        if cli.service
        {
            uninstall_windows_service()?;
        }
        if cli.task
        {
            uninstall_windows_task()?;
        }
        uninstall_windivert_drivers()?;
        let mut removed = remove_windows_driver_artifacts(&bin_dir)?;
        if cli
            .prefix
            .is_none()
            && let Ok(exe) = std::env::current_exe()
            && let Some(exe_dir) = exe.parent()
            && exe_dir != bin_dir
        {
            removed += remove_windows_driver_artifacts(exe_dir)?;
        }
        if removed > 0
        {
            println!("Removed WinDivert artifacts: {removed}");
        }
    }
    println!("Uninstalled zapret-rs artifacts under {}", prefix.display());
    Ok(())
}

/// Parses `zapret-rs install` CLI flags and executes installation.
pub fn run_install_cli<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_parsed_cli::<InstallCli, _, _, _, _>(args, "install error", |cli| perform_install(&cli))
}

/// Parses `zapret-rs uninstall` CLI flags and removes installed artifacts.
pub fn run_uninstall_cli<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_parsed_cli::<UninstallCli, _, _, _, _>(args, "uninstall error", |cli| perform_uninstall(&cli))
}
