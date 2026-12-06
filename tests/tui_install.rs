//! Tests for Tab 5 TUI host Install and Uninstall keybinds, target modes, and command workflows.

#![cfg(feature = "tui")]

use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{Terminal, backend::TestBackend, layout::Rect};

use zapret_rs::tui::install_actions::{
    HostInstallMode, HostUninstallMode, is_running_from_installed_bin, run_install_subcommand,
};
use zapret_rs::tui::keybind_schema::Keybinds;
use zapret_rs::tui::mouse::handle_mouse_event;
use zapret_rs::tui::{ActiveTab, AppState, ModalPurpose, draw_app};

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

/// Finds rendered `(x, y)` coordinates of `needle` inside a `TestBackend` terminal buffer.
fn find_text_coords(term: &Terminal<TestBackend>, needle: &str) -> Option<(u16, u16)>
{
    let buf = term
        .backend()
        .buffer();
    for y in 0..buf.area.height
    {
        let row: String = (0..buf.area.width)
            .map(|x| buf[(x, y)].symbol())
            .collect();
        if let Some(byte_idx) = row.find(needle)
        {
            let col = row[..byte_idx]
                .chars()
                .count();
            return u16::try_from(col)
                .ok()
                .map(|x| (x, y));
        }
    }
    None
}

#[test]
fn status_tab_keys_and_rendered_chips_open_install_and_uninstall_modals()
{
    let mut state = AppState::new(None, None, false);
    state.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE));
    assert_eq!(state.tab, ActiveTab::Status);

    state.handle_key(KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE));
    assert_eq!(
        state
            .modal
            .as_ref()
            .map(|m| m.purpose),
        Some(ModalPurpose::InstallHost)
    );
    state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(
        state
            .modal
            .is_none()
    );

    state.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    assert_eq!(
        state
            .modal
            .as_ref()
            .map(|m| m.purpose),
        Some(ModalPurpose::UninstallHost)
    );
    state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

    let area = Rect::new(0, 0, 120, 32);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).expect("test terminal");
    term.draw(|f| draw_app(f, &state))
        .expect("draw Tab 5");

    let (ix, iy) = find_text_coords(&term, "[i] Install").expect("rendered [i] Install chip");
    let (ux, uy) = find_text_coords(&term, "[u] Uninstall").expect("rendered [u] Uninstall chip");
    assert_eq!(iy, uy);

    let left_click = |column, row| MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column,
        row,
        modifiers: KeyModifiers::NONE,
    };
    handle_mouse_event(&mut state, left_click(ix + 1, iy), area);
    assert_eq!(
        state
            .modal
            .as_ref()
            .map(|m| m.purpose),
        Some(ModalPurpose::InstallHost)
    );
    state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

    handle_mouse_event(&mut state, left_click(ux + 1, uy), area);
    assert_eq!(
        state
            .modal
            .as_ref()
            .map(|m| m.purpose),
        Some(ModalPurpose::UninstallHost)
    );
}

#[test]
fn modal_tab_key_and_footer_chip_cycle_install_and_uninstall_modes()
{
    let mut state = AppState::new(None, None, false);
    state.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE));
    state.handle_key(KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE));

    let first_preview = state
        .modal
        .as_ref()
        .map(|m| {
            m.command_preview
                .clone()
        })
        .expect("install modal");
    state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    let second_preview = state
        .modal
        .as_ref()
        .map(|m| {
            m.command_preview
                .clone()
        })
        .expect("install modal after Tab");
    assert_ne!(first_preview, second_preview);

    // Clicking the rendered `[Tab] Mode` chip advances to the third install mode cleanly.
    let area = Rect::new(0, 0, 120, 32);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).expect("test terminal");
    term.draw(|f| draw_app(f, &state))
        .expect("draw install modal");
    let (tx, ty) = find_text_coords(&term, "[Tab] Mode").expect("rendered [Tab] Mode chip");
    handle_mouse_event(
        &mut state,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: tx + 1,
            row: ty,
            modifiers: KeyModifiers::NONE,
        },
        area,
    );
    let third_preview = state
        .modal
        .as_ref()
        .map(|m| {
            m.command_preview
                .clone()
        })
        .expect("install modal after chip click");
    assert_ne!(second_preview, third_preview);

    state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    state.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    let u0 = state
        .modal
        .as_ref()
        .map(|m| {
            m.command_preview
                .clone()
        })
        .expect("uninstall modal");
    state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    let u1 = state
        .modal
        .as_ref()
        .map(|m| {
            m.command_preview
                .clone()
        })
        .expect("uninstall modal after Tab");
    assert_ne!(u0, u1);
}

#[cfg(unix)]
#[test]
fn run_install_subcommand_captures_output_errors_and_rejects_symlinks()
{
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let tmp_dir = std::env::temp_dir().join(format!("zapret_rs_tui_install_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let stub = tmp_dir.join("stub-installer.sh");
    std::fs::write(&stub, "#!/bin/sh\nif [ \"$1\" = \"install\" ]; then\n  echo \"Installed ok: $*\"\n  exit 0\nfi\necho \"simulated failure: $1\" >&2\nexit 2\n")
        .expect("write stub");
    let mut perms = std::fs::metadata(&stub)
        .expect("stat")
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&stub, perms).expect("chmod");

    let ok = run_install_subcommand(&stub, &["install", "--no-caps"], false, false, None)
        .expect("install stub success");
    assert_eq!(ok, "Installed ok: install --no-caps");

    let err = run_install_subcommand(&stub, &["uninstall"], false, false, None)
        .expect_err("uninstall stub failure");
    assert_eq!(err, "simulated failure: uninstall");

    let link = tmp_dir.join("stub-link");
    symlink(&stub, &link).expect("symlink");
    let sym_err =
        run_install_subcommand(&link, &["install"], false, false, None).expect_err("symlink rejection");
    assert!(sym_err.contains("refusing symlink"));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
