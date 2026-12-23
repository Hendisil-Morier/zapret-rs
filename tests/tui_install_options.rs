//! Unit tests for composable Tab 5 Install/Uninstall options and checklist modal rendering.

#![cfg(feature = "tui")]

use ratatui::{Terminal, backend::TestBackend};

use zapret_rs::tui::install::options::{HostInstallOptions, HostUninstallOptions, WinInstallRunner};
use zapret_rs::tui::theme::config::Theme;
use zapret_rs::tui::{AuthModal, ModalPurpose, draw_auth_modal};

#[test]
fn composable_install_options_toggle_enforce_rules_and_build_args()
{
    let mut linux =
        HostInstallOptions { system_prefix: false, symlinks: true, grant_caps: false, ..Default::default() };
    assert!(!linux.needs_elevation_for(false));
    assert_eq!(linux.build_args_for(false), vec!["install", "--symlinks", "--no-caps"]);

    // Ticking Network capabilities on User (~/.local) works cleanly without forcing /usr/local.
    linux.toggle_row_for(3, false);
    assert!(!linux.system_prefix && linux.grant_caps);
    assert!(linux.needs_elevation_for(false));
    assert_eq!(linux.build_args_for(false), vec!["install", "--symlinks"]);

    // Ticking systemd forces /usr/local; selecting User (~/.local) clears systemd automatically.
    linux.toggle_row_for(4, false);
    assert!(linux.systemd && linux.system_prefix);
    assert_eq!(
        linux.build_args_for(false),
        vec!["install", "--prefix", "/usr/local", "--symlinks", "--systemd"]
    );
    linux.toggle_row_for(0, false);
    assert!(!linux.system_prefix && !linux.systemd);

    let mut win = HostInstallOptions::default();
    assert_eq!(win.win_runner, WinInstallRunner::Task);
    win.toggle_row_for(3, true); // --autostart
    assert_eq!(win.build_args_for(true), vec!["install", "--task", "--autostart"]);
    win.toggle_row_for(2, true); // switch radio to Service keeping autostart
    assert_eq!(win.build_args_for(true), vec!["install", "--service", "--autostart"]);
    win.toggle_row_for(0, true); // Binary + Lua only clears autostart & drops elevation
    assert!(!win.needs_elevation_for(true));
    assert_eq!(win.build_args_for(true), vec!["install"]);
}

#[test]
fn composable_uninstall_options_toggle_rules_and_previews()
{
    let mut linux = HostUninstallOptions::default_for_host(false);
    assert!(!linux.needs_elevation_for(false));
    assert_eq!(linux.build_args_for(false), vec!["uninstall"]);
    linux.toggle_row_for(2, false); // --systemd implies /usr/local
    assert!(linux.systemd && linux.system_prefix && linux.needs_elevation_for(false));
    assert_eq!(linux.build_args_for(false), vec!["uninstall", "--prefix", "/usr/local", "--systemd"]);

    let mut win = HostUninstallOptions { keep_bin: false, ..HostUninstallOptions::default_for_host(false) };
    assert!(
        win.command_preview_for(true, true)
            .contains("post-exit .exe cleanup")
    );
    win.toggle_row_for(2, true); // enable --keep-bin
    assert_eq!(win.build_args_for(true), vec!["uninstall", "--task", "--service", "--keep-bin"]);
    assert!(
        !win.command_preview_for(true, true)
            .contains("post-exit")
    );
}

#[test]
fn install_checklist_modal_renders_ticks_and_password_tab_chip_when_elevated()
{
    let opts = HostInstallOptions {
        system_prefix: true,
        symlinks: true,
        grant_caps: true,
        systemd: false,
        ..Default::default()
    };
    let modal = AuthModal::with_options(
        ModalPurpose::InstallHost,
        opts.command_preview_for(false),
        true,
        opts.rows_for(false),
        opts.selected_row,
    );
    let mut term = Terminal::new(TestBackend::new(120, 32)).expect("test terminal");
    term.draw(|f| draw_auth_modal(f, &modal, &Theme::neon()))
        .expect("draw checklist modal");
    let rendered: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(rendered.contains("( ) User prefix (~/.local)"));
    assert!(rendered.contains("(o) System prefix (/usr/local)"));
    assert!(rendered.contains("[x] Network capabilities (setcap)"));
    assert!(rendered.contains("[Tab] Password"));
    assert!(rendered.contains("[Esc] Cancel"));

    // Verify long Uninstall hint keeps `[Esc] Cancel` unclipped even on narrower 80-col terminals.
    let uninstall = AuthModal::with_options(
        ModalPurpose::UninstallHost,
        HostUninstallOptions::default().command_preview_for(false, false),
        true,
        HostUninstallOptions::default().rows_for(false),
        0,
    );
    let mut narrow = Terminal::new(TestBackend::new(80, 28)).expect("narrow terminal");
    narrow
        .draw(|f| draw_auth_modal(f, &uninstall, &Theme::neon()))
        .expect("draw uninstall modal");
    let narrow_rendered: String = narrow
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(narrow_rendered.contains("[Esc]"));
    assert!(narrow_rendered.contains("Cancel"));
}
