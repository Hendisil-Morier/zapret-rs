//! Cross-platform unit tests for Windows privilege, elevation quoting, and service-discovery helpers.

/// Windows `%ProgramData%` system socket candidate helpers under test.
use std::ffi::OsStr;
/// Path helpers for verifying control socket candidate deduplication and fallback order.
use std::path::{Path, PathBuf};

/// `clap` CLI flag parser used to verify `--windows-service`.
use clap::Parser;

/// `CliArgs` definition parsed for `--windows-service` checks.
use zapret_rs::config::CliArgs;
/// System socket candidate ordering and `%ProgramData%` resolver under test.
use zapret_rs::control::{
    collect_control_socket_candidates, default_windows_system_control_socket_path_with,
};
/// Win32 command-line quoting, UTF-16 encoding, and `"runas"` safety guards under test.
use zapret_rs::runtime::{format_windows_params, quote_windows_arg, to_utf16_nul};
/// Windows service name constant and SCM CLI argument builder under test.
use zapret_rs::tools::daemon::{WINDOWS_SERVICE_NAME, build_windows_service_daemon_args};
/// Windows Scheduled Task XML, SCM `binPath=`, and `schtasks` query parser helpers under test.
use zapret_rs::tools::{
    ScServiceState, ScStartOutcome, WINDOWS_TASK_NAME, parse_sc_start_result, parse_schtasks_query_exists,
    try_build_windows_service_binpath, try_render_windows_task_xml,
};
/// TUI Windows Service vs Scheduled Task selection and Tab 5 status note formatters under test.
#[cfg(feature = "tui")]
use zapret_rs::tui::{
    daemon::launch::{WindowsLaunchBackend, select_windows_launch_backend},
    status::probe::format_windows_background_runner_note,
};

#[test]
fn windows_system_control_socket_path_uses_program_data_with_fallback()
{
    assert_eq!(
        default_windows_system_control_socket_path_with(Some(OsStr::new(r"D:\ProgramData"))),
        PathBuf::from(r"D:\ProgramData").join("zapret-rs/control.sock")
    );
    assert_eq!(
        default_windows_system_control_socket_path_with(Some(OsStr::new(""))),
        PathBuf::from(r"C:\ProgramData").join("zapret-rs/control.sock")
    );
    assert_eq!(
        default_windows_system_control_socket_path_with(None),
        PathBuf::from(r"C:\ProgramData").join("zapret-rs/control.sock")
    );
}

#[test]
fn control_socket_candidate_list_preserves_precedence_and_deduplicates()
{
    let custom = Path::new("/tmp/custom/control.sock");
    let temp = Path::new(r"C:\Users\Alice\AppData\Local\Temp\zapret-rs\control.sock");
    let progdata = Path::new(r"C:\ProgramData\zapret-rs\control.sock");

    let list = collect_control_socket_candidates(Some(custom), None, Some(temp), Some(progdata));
    assert_eq!(list, vec![custom.to_path_buf(), temp.to_path_buf(), progdata.to_path_buf()]);

    // Selecting the system socket explicitly must not append a duplicate entry.
    let dedup = collect_control_socket_candidates(Some(progdata), None, Some(temp), Some(progdata));
    assert_eq!(dedup, vec![progdata.to_path_buf(), temp.to_path_buf()]);
}

#[test]
fn windows_arg_quoting_handles_spaces_quotes_trailing_slashes_and_rejects_nul()
{
    assert_eq!(quote_windows_arg(OsStr::new("--nft")).expect("plain"), "--nft");
    assert_eq!(quote_windows_arg(OsStr::new("")).expect("empty"), "\"\"");
    assert_eq!(
        quote_windows_arg(OsStr::new(r"C:\My Config\nfqws2.toml")).expect("spaced path"),
        "\"C:\\My Config\\nfqws2.toml\""
    );
    assert_eq!(quote_windows_arg(OsStr::new("say \"hi\"")).expect("embedded quotes"), "\"say \\\"hi\\\"\"");
    assert_eq!(
        quote_windows_arg(OsStr::new(r"C:\Dir With Space\")).expect("trailing slash"),
        "\"C:\\Dir With Space\\\\\""
    );
    assert!(quote_windows_arg(OsStr::new("bad\0arg")).is_err());

    let joined = format_windows_params(["daemon", "--config", r"C:\My Config\nfqws2.toml", "--nft"])
        .expect("format params");
    assert_eq!(joined, "daemon --config \"C:\\My Config\\nfqws2.toml\" --nft");

    let utf16 = to_utf16_nul("runas").expect("utf16");
    assert_eq!(
        utf16
            .last()
            .copied(),
        Some(0)
    );
    assert!(to_utf16_nul("bad\0str").is_err());
}

#[test]
fn windows_service_cli_flag_and_daemon_args_build_cleanly()
{
    assert_eq!(WINDOWS_SERVICE_NAME, "zapret-rs");
    let cli = CliArgs::try_parse_from(["nfqws2", "--windows-service", "--config", "nfqws2.toml"])
        .expect("--windows-service parses");
    assert!(cli.windows_service);

    let args = build_windows_service_daemon_args(
        Path::new(r"C:\ProgramData\zapret-rs\nfqws2.toml"),
        Path::new(r"C:\ProgramData\zapret-rs\control.sock"),
    )
    .expect("build service args");
    assert_eq!(
        args,
        [
            "daemon",
            "--windows-service",
            "--config",
            r"C:\ProgramData\zapret-rs\nfqws2.toml",
            "--control-socket",
            r"C:\ProgramData\zapret-rs\control.sock",
        ]
    );
    assert!(build_windows_service_daemon_args(Path::new("bad\0cfg"), Path::new("sock")).is_err());
}

#[test]
fn windows_task_xml_escapes_paths_honors_autostart_and_rejects_invalid_inputs()
{
    assert_eq!(WINDOWS_TASK_NAME, "zapret-rs");

    let on_demand = try_render_windows_task_xml(
        Path::new(r"C:\Tools & Apps\zapret-rs.exe"),
        Path::new(r"C:\Users\Alice\AppData\Roaming\zapret-rs\nfqws2.toml"),
        Path::new(r"C:\Users\Alice\AppData\Local\Temp\zapret-rs\control.sock"),
        false,
    )
    .expect("on-demand task XML");
    assert!(on_demand.contains("encoding=\"UTF-8\""));
    assert!(on_demand.contains("<RunLevel>HighestAvailable</RunLevel>"));
    assert!(on_demand.contains("<AllowStartOnDemand>true</AllowStartOnDemand>"));
    assert!(on_demand.contains("<Command>C:\\Tools &amp; Apps\\zapret-rs.exe</Command>"));
    assert!(!on_demand.contains("<LogonTrigger>"));

    let autostart = try_render_windows_task_xml(
        Path::new(r"C:\bin\zapret-rs.exe"),
        Path::new(r"C:\cfg\nfqws2.toml"),
        Path::new(r"C:\tmp\control.sock"),
        true,
    )
    .expect("autostart task XML");
    assert!(autostart.contains("<LogonTrigger>"));

    assert!(
        try_render_windows_task_xml(
            Path::new("relative\\zapret-rs.exe"),
            Path::new(r"C:\cfg\nfqws2.toml"),
            Path::new(r"C:\tmp\control.sock"),
            false,
        )
        .is_err()
    );
    assert!(
        try_render_windows_task_xml(
            Path::new("C:\\bin\\zapret-rs.exe\n<Evil/>"),
            Path::new(r"C:\cfg\nfqws2.toml"),
            Path::new(r"C:\tmp\control.sock"),
            false,
        )
        .is_err()
    );

    assert!(parse_schtasks_query_exists(true, "Folder: \\\nTaskName: \\zapret-rs\nStatus: Ready\n"));
    assert!(!parse_schtasks_query_exists(false, "ERROR: The system cannot find the file specified.\n"));
    assert!(!parse_schtasks_query_exists(true, "ERROR: cannot find task"));
}

#[test]
fn windows_service_binpath_quotes_paths_and_rejects_invalid_inputs()
{
    let binpath = try_build_windows_service_binpath(
        Path::new(r"C:\Program Files\zapret-rs\zapret-rs.exe"),
        Path::new(r"C:\ProgramData\zapret-rs\nfqws2.toml"),
        Path::new(r"D:\Shared Dir\control.sock"),
    )
    .expect("service binPath");
    assert_eq!(
        binpath,
        "\"C:\\Program Files\\zapret-rs\\zapret-rs.exe\" daemon --windows-service --config C:\\ProgramData\\zapret-rs\\nfqws2.toml --control-socket \"D:\\Shared Dir\\control.sock\""
    );
    assert!(
        try_build_windows_service_binpath(
            Path::new("relative.exe"),
            Path::new(r"C:\cfg\nfqws2.toml"),
            Path::new(r"C:\cfg\control.sock"),
        )
        .is_err()
    );
    assert!(
        try_build_windows_service_binpath(
            Path::new(r"C:\zapret-rs.exe"),
            Path::new("C:\\cfg\\bad\ncfg.toml"),
            Path::new(r"C:\cfg\control.sock"),
        )
        .is_err()
    );
}

#[test]
fn windows_service_start_parser_and_tui_backend_priority_work_cleanly()
{
    assert_eq!(parse_sc_start_result(true, "STATE: 2 START_PENDING"), ScStartOutcome::Started);
    assert_eq!(
        parse_sc_start_result(false, "[SC] StartService FAILED 1056:\nAn instance is already running."),
        ScStartOutcome::Started
    );
    assert_eq!(
        parse_sc_start_result(false, "[SC] StartService FAILED 5:\nAccess is denied."),
        ScStartOutcome::AccessDenied
    );
    assert_eq!(
        parse_sc_start_result(false, "[SC] OpenService FAILED 1060"),
        ScStartOutcome::Failed("[SC] OpenService FAILED 1060".to_owned())
    );

    #[cfg(feature = "tui")]
    {
        assert_eq!(
            select_windows_launch_backend(ScServiceState::Stopped, true),
            Some(WindowsLaunchBackend::Service)
        );
        assert_eq!(
            select_windows_launch_backend(ScServiceState::Running, false),
            Some(WindowsLaunchBackend::Service)
        );
        assert_eq!(
            select_windows_launch_backend(ScServiceState::Missing, true),
            Some(WindowsLaunchBackend::Task)
        );
        assert_eq!(select_windows_launch_backend(ScServiceState::Missing, false), None);
        assert_eq!(
            format_windows_background_runner_note(ScServiceState::Running, false),
            "Windows Service (zapret-rs): running | Scheduled Task: not installed"
        );
        assert_eq!(
            format_windows_background_runner_note(ScServiceState::Missing, true),
            "Windows Service (zapret-rs): not installed | Scheduled Task: installed"
        );
    }
}
