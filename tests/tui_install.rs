//! Tests for Tab 5 TUI host Install and Uninstall keybinds, target modes, and command workflows.

use std::path::Path;

use zapret_rs::tui::install_actions::{HostInstallMode, HostUninstallMode, is_running_from_installed_bin};
use zapret_rs::tui::keybind_schema::Keybinds;

#[test]
fn status_keybinds_default_to_i_and_u_and_preserve_sparse_toml()
{
    let kb = Keybinds::default();
    assert_eq!(
        kb.status
            .install
            .primary_label(),
        "i"
    );
    assert_eq!(
        kb.status
            .uninstall
            .primary_label(),
        "u"
    );

    // Partial [keybinds.status] section must preserve new defaults cleanly.
    let parsed: Keybinds = toml::from_str("[status]\nrefresh = [\"F5\"]\n").expect("parse keybinds");
    assert_eq!(
        parsed
            .status
            .refresh
            .primary_label(),
        "F5"
    );
    assert_eq!(
        parsed
            .status
            .install
            .primary_label(),
        "i"
    );
    assert_eq!(
        parsed
            .status
            .uninstall
            .primary_label(),
        "u"
    );
}

#[test]
fn host_install_modes_cycle_build_args_and_flag_elevation()
{
    let linux_cases: &[(HostInstallMode, &[&str], bool)] = &[
        (HostInstallMode::UserLocal, &["install", "--symlinks", "--no-caps"], false),
        (HostInstallMode::SystemWithCaps, &["install", "--prefix", "/usr/local", "--symlinks"], true),
        (
            HostInstallMode::SystemdService,
            &["install", "--prefix", "/usr/local", "--symlinks", "--systemd"],
            true,
        ),
    ];
    let mut cur = HostInstallMode::LINUX_MODES[0];
    for &(expected_mode, expected_args, expected_elev) in linux_cases
    {
        assert_eq!(cur, expected_mode);
        assert_eq!(cur.needs_elevation(), expected_elev);
        assert_eq!(
            cur.build_args()
                .as_slice(),
            expected_args
        );
        cur = cur.next_in(HostInstallMode::LINUX_MODES);
    }
    assert_eq!(cur, linux_cases[0].0);

    let win_cases: &[(HostInstallMode, &[&str])] = &[
        (HostInstallMode::WindowsTask, &["install", "--task"]),
        (HostInstallMode::WindowsTaskAutostart, &["install", "--task", "--autostart"]),
        (HostInstallMode::WindowsService, &["install", "--service"]),
        (HostInstallMode::WindowsServiceAutostart, &["install", "--service", "--autostart"]),
    ];
    let mut win_cur = HostInstallMode::WINDOWS_MODES[0];
    for &(expected_mode, expected_args) in win_cases
    {
        assert_eq!(win_cur, expected_mode);
        assert!(win_cur.needs_elevation());
        assert_eq!(
            win_cur
                .build_args()
                .as_slice(),
            expected_args
        );
        win_cur = win_cur.next_in(HostInstallMode::WINDOWS_MODES);
    }
    assert_eq!(win_cur, win_cases[0].0);
}

#[test]
fn host_uninstall_modes_build_platform_args_and_detect_installed_exe()
{
    assert!(!HostUninstallMode::UserLocal.needs_elevation());
    assert_eq!(HostUninstallMode::UserLocal.build_args_for(false), vec!["uninstall"]);
    assert!(HostUninstallMode::SystemSystemd.needs_elevation());
    assert_eq!(
        HostUninstallMode::SystemSystemd.build_args_for(false),
        vec!["uninstall", "--prefix", "/usr/local", "--systemd"]
    );

    assert!(HostUninstallMode::RunnerOnlyKeepExe.needs_elevation());
    assert_eq!(
        HostUninstallMode::RunnerOnlyKeepExe.build_args_for(true),
        vec!["uninstall", "--task", "--service", "--keep-bin"]
    );
    assert_eq!(
        HostUninstallMode::FullUninstall.build_args_for(true),
        vec!["uninstall", "--task", "--service"]
    );
    let preview_locked = HostUninstallMode::FullUninstall.command_preview_for(true, true);
    assert!(preview_locked.contains("post-exit .exe cleanup"));

    let home = Path::new("/home/alice");
    assert!(is_running_from_installed_bin(Path::new("/home/alice/.local/bin/zapret-rs"), false, Some(home)));
    assert!(is_running_from_installed_bin(Path::new("/usr/local/bin/zapret-rs"), false, Some(home)));
    assert!(!is_running_from_installed_bin(Path::new("/tmp/downloads/zapret-rs"), false, Some(home)));

    let win_home = Path::new("C:\\Users\\Alice");
    assert!(is_running_from_installed_bin(
        Path::new("C:\\users\\alice\\.local\\bin\\ZAPRET-RS.EXE"),
        true,
        Some(win_home)
    ));
    assert!(!is_running_from_installed_bin(Path::new("D:\\portable\\zapret-rs.exe"), true, Some(win_home)));
}
