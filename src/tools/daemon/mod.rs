//! Daemon CLI dispatcher and Linux/Windows event-loop runtimes.

/// Shared `nfqws2` daemon CLI runner (`run_nfqws2_cli`).
pub mod cli;
/// Shared control IPC, error enum, timer-loop, port-range, and packet-dispatch helpers across OS runners.
#[cfg(any(target_os = "linux", windows))]
pub mod common;
/// Linux `nfqws2` NFQUEUE daemon startup and event loop runtime.
#[cfg(target_os = "linux")]
pub mod linux;
/// Shared `config.toml` daemon override model and path helpers reused across TUI and headless runners.
pub mod overrides;
/// Native Windows Service Control Manager (`--windows-service`) wrapper and argument builder.
pub mod win_service;
/// Windows WinDivert daemon startup pipeline and event loop.
#[cfg(windows)]
pub mod windows;

/// Public API re-export for the shared `nfqws2` daemon CLI entry point.
pub use cli::run_nfqws2_cli;
/// Public API re-export for the unified daemon startup and runtime error enum.
#[cfg(any(target_os = "linux", windows))]
pub use common::DaemonError;
/// Public API re-exports for shared `config.toml` daemon override helpers.
pub use overrides::{DaemonAppOverrides, default_autohostlist_debug_path, read_app_autohostlist_debug};
/// Public API re-exports for Windows service constant and argument construction.
pub use win_service::{WINDOWS_SERVICE_NAME, build_windows_service_daemon_args};
