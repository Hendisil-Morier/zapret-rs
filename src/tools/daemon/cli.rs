//! Shared `nfqws2` daemon CLI entrypoint powering both standalone `nfqws2` and `zapret-rs daemon`.

/// Argument list forwarding supporting `argv[0]` multicall and `--strat-finder` dispatch.
use std::ffi::OsString;
/// Process exit status code allowing deterministic RAII cleanup before termination.
use std::process::ExitCode;

/// CLI flag definitions parsed before dispatching Linux runtime execution.
use crate::config::CliArgs;
/// Linux daemon runtime startup and event loop runner.
#[cfg(target_os = "linux")]
use crate::tools::daemon::linux::run_daemon_linux;
/// Windows Service Control Manager dispatcher (`--windows-service`).
use crate::tools::daemon::win_service::run_windows_service;
/// Windows WinDivert daemon runtime startup and event loop runner.
#[cfg(windows)]
use crate::tools::daemon::windows::run_daemon_windows;
/// Shared CLI parse + exit mapper across multicall applets.
use crate::tools::multicall::parse_cli_or_exit;
/// Shared strategy finder CLI dispatch (`--strat-finder`).
use crate::tools::strat::cli::{extract_strat_finder_args, run_strat_finder_cli};

/// Executes the `nfqws2` daemon or `--strat-finder` CLI from an arbitrary argument list.
pub fn run_nfqws2_cli<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let argv: Vec<OsString> = args
        .into_iter()
        .map(Into::into)
        .collect();
    if let Some(sf_args) = extract_strat_finder_args(
        argv.iter()
            .cloned(),
    )
    {
        return run_strat_finder_cli(sf_args);
    }
    let cli = match parse_cli_or_exit::<CliArgs, _, _>(argv, 2)
    {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    #[cfg(target_os = "linux")]
    {
        if cli.windows_service
        {
            return match run_windows_service(&cli)
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) =>
                {
                    eprintln!("nfqws2 error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        match run_daemon_linux(&cli)
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) =>
            {
                eprintln!("nfqws2 error: {err}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(windows)]
    {
        let res = if cli.windows_service { run_windows_service(&cli) } else { run_daemon_windows(&cli) };
        match res
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) =>
            {
                eprintln!("nfqws2 error: {err}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        if cli.windows_service
        {
            if let Err(err) = run_windows_service(&cli)
            {
                eprintln!("nfqws2 error: {err}");
            }
            return ExitCode::FAILURE;
        }
        let _ = cli;
        eprintln!("nfqws2 error: packet interception is not yet implemented on this OS");
        ExitCode::FAILURE
    }
}
