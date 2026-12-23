//! Daemon process lifecycle, privilege dropping, Linux capability retention, and signal flags.

/// Linux capability checks, bounding-set drops, and `CAP_NET_ADMIN`/`CAP_NET_RAW` retention.
#[cfg(target_os = "linux")]
pub mod caps;
/// Typed process lifecycle and privilege transition error enum.
pub mod error;
/// OS-agnostic runtime privilege checks and elevation-drop wrappers.
pub mod privilege;
/// UID/GID identity parsing, `getpwnam_r` resolution, `chdir`, PID file guard, and `daemonize`.
#[cfg(target_os = "linux")]
pub mod process;
/// Async-signal-safe termination and reload flags with Unix/Windows handler installation.
pub mod signals;
/// Trusted system binary resolution and executable safety checks avoiding `PATH` hijacking.
pub mod trusted_bin;
/// Windows command-line quoting and on-demand Win32 UAC `"runas"` elevation helpers.
pub mod win_elevate;
/// Writable Lua directory preparation and `WRITABLE` environment export (`--writable`).
pub mod writable;

/// Re-exported capability constants and privilege retention helpers.
#[cfg(target_os = "linux")]
pub use caps::{
    CAP_MASK_NET, SECBIT_NO_SETUID_FIXUP, clear_child_privileges, has_effective_caps,
    retain_net_capabilities, retain_net_capabilities_for, retain_net_capabilities_from_root,
    set_process_caps,
};
/// Re-exported process lifecycle error type.
pub use error::ProcessError;
/// Re-exported OS-agnostic privilege checks and elevation-drop wrappers.
pub use privilege::{
    IdentitySpec, current_uid_or_zero, drop_elevated_root_if_needed, has_no_new_privs,
    has_packet_capture_privileges,
};
/// Re-exported identity resolution, privilege drop, `chdir`, PID guard, and daemonization helpers.
#[cfg(target_os = "linux")]
pub use process::{
    PidFileGuard, apply_chdir, daemonize, drop_privileges, drop_privileges_for, drop_sudo_root_if_needed,
    parse_uid_spec, resolve_identity, resolve_user_spec,
};
/// Re-exported signal handler registration and atomic flag helpers.
#[cfg(unix)]
pub use signals::poll_fd_events;
pub use signals::{
    install_signal_handlers, quit_flag, reload_flag, reset_signal_flags, take_reload_requested,
};
/// Re-exported trusted binary resolution, sudo command construction, and path validation helpers.
pub use trusted_bin::{build_trusted_sudo_command, resolve_trusted_system_bin, validate_trusted_bin_path};
/// Re-exported Windows quoting and UAC elevation helpers.
pub use win_elevate::{format_windows_params, quote_windows_arg, spawn_elevated_windows, to_utf16_nul};
/// Re-exported `--writable` directory defaults and preparation helpers.
pub use writable::{
    DEFAULT_WRITABLE_SUBDIR, ensure_writable_dir, prepare_writable_dir, resolve_default_writable_dir,
};
