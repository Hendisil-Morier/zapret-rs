//! Regression tests for TUI redraw pacing, scroll clamping, wrapped hit-testing, and inline editing.

#![cfg(feature = "tui")]

/// Temporary filesystem fixtures for hostlist change detection checks.
use std::fs;

/// Keyboard and mouse event builders.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
/// Headless terminal buffer for verifying wrapped layout and modal rendering.
use ratatui::{Terminal, backend::TestBackend, layout::Rect};

/// Telemetry record types for packet detail scroll and metadata layout tests.
use zapret_rs::telemetry::{PacketRecord, PacketVerdict};
/// Mouse click/scroll router under test.
use zapret_rs::tui::mouse::core::handle_mouse_event;
/// Runner guard validating mutual exclusion between daemon lifecycle, scans, cycles, and speed checks.
use zapret_rs::tui::session::runner::daemon_action_conflict;
/// TUI state, modals, actions, and renderer under test.
use zapret_rs::tui::{
    ActiveTab, AppAction, AppState, FinderField, PromptKind, PromptModal, draw_app,
    settings::state::SettingsFocus,
};

/// Builds a keyboard event with optional modifiers.
fn key_mod(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent
{
    KeyEvent::new(code, modifiers)
}

/// Builds an unmodified keyboard event.
fn key(code: KeyCode) -> KeyEvent
{
    key_mod(code, KeyModifiers::NONE)
}

/// Renders `state` at `(w, h)` and returns each screen line as a `String`.
fn render_lines(state: &AppState, w: u16, h: u16) -> Vec<String>
{
    let mut term = Terminal::new(TestBackend::new(w, h)).expect("test backend");
    term.draw(|f| draw_app(f, state))
        .expect("draw app");
    let buf = term
        .backend()
        .buffer();
    (0..h)
        .map(|y| {
            (0..w)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
        })
        .collect()
}

/// Verifies Tab 2 Web UI row remains visible and clickable when header lines wrap onto extra rows.
#[test]
fn tab2_wrapped_controller_keeps_web_ui_clickable()
{
    let mut state = AppState::new(None, None, false);
    state.tab = ActiveTab::Run;
    state
        .finder
        .output_path =
        "/very/long/custom/directory/path/that/forces/wrapping/on/narrow/terminals/nfqws2.toml".to_owned();
    state
        .config
        .parsed_profiles = vec![
        "youtube_tls13_multisplit".to_owned(),
        "discord_quic_fake".to_owned(),
        "steam_tls12_disorder".to_owned(),
    ];
    state.web_status = Some(("http://192.168.1.50:8787".to_owned(), "1234-5678".to_owned()));

    let area = Rect::new(0, 0, 80, 30);
    let lines = render_lines(&state, area.width, area.height);
    let (web_x, web_y) = lines
        .iter()
        .enumerate()
        .find_map(|(y, line)| {
            line.find("http://192.168.1.50:8787")
                .map(|byte| {
                    (
                        line[..byte]
                            .chars()
                            .count() as u16
                            + 2,
                        y as u16,
                    )
                })
        })
        .unwrap_or_else(|| panic!("wrapped Web UI URL must stay visible in:\n{}", lines.join("\n")));
    assert!(web_y > 8, "expected wrapped lines above Web UI row, got y={web_y}");

    let click = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: web_x,
        row: web_y,
        modifiers: KeyModifiers::NONE,
    };
    assert_eq!(handle_mouse_event(&mut state, click, area), AppAction::OpenWebUi);

    let (stop_x, stop_y) = lines
        .iter()
        .enumerate()
        .find_map(|(y, line)| {
            line.find("[W] Stop")
                .map(|byte| {
                    (
                        line[..byte]
                            .chars()
                            .count() as u16
                            + 1,
                        y as u16,
                    )
                })
        })
        .expect("wrapped [W] Stop chip must stay clickable");
    let stop_click = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: stop_x,
        row: stop_y,
        modifiers: KeyModifiers::NONE,
    };
    assert_eq!(handle_mouse_event(&mut state, stop_click, area), AppAction::StopWebUi);
}

/// Verifies Tab 3 pane keyboard scroll and Tab 5 `hscroll` clamp instead of growing unbounded.
#[test]
fn config_and_status_keyboard_scroll_clamp_to_bounds()
{
    let mut state = AppState::new(None, None, false);
    state.tab = ActiveTab::Config;
    state.set_active_toml("k1 = 1\nk2 = 2\nk3 = 3\n".to_owned());
    let _ = render_lines(&state, 100, 24);
    for _ in 0..10
    {
        state.handle_key(key(KeyCode::PageDown));
    }
    assert_eq!(
        state
            .config
            .toml_scroll,
        0
    );

    let many_lines = (1..=40)
        .map(|i| format!("key_{i} = {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    state.set_active_toml(many_lines);
    let _ = render_lines(&state, 100, 20);
    state.handle_key(key(KeyCode::End));
    let bottom = state
        .config
        .toml_scroll;
    assert!(bottom > 0 && bottom < 40);
    state.handle_key(key(KeyCode::Down));
    assert_eq!(
        state
            .config
            .toml_scroll,
        bottom
    );

    state.tab = ActiveTab::Status;
    state.refresh_status_checks();
    let _ = render_lines(&state, 120, 24);
    for _ in 0..20
    {
        state.handle_key(key(KeyCode::Right));
    }
    let after_right = state
        .status
        .hscroll;
    state.handle_key(key(KeyCode::Right));
    assert_eq!(
        state
            .status
            .hscroll,
        after_right
    );
}

/// Verifies `Ctrl+y` can be bound on Tab 7, `Ctrl+c` cancels capture, and inline inputs support cursor keys.
#[test]
fn settings_capture_ctrl_y_and_inline_editors_support_cursor_keys()
{
    let mut state = AppState::new(None, None, false);
    state.tab = ActiveTab::Settings;
    state
        .settings
        .focus = SettingsFocus::Keybinds;
    state.handle_key(key(KeyCode::Enter));
    assert!(
        state
            .settings
            .capturing_rebind
    );

    state.handle_key(key_mod(KeyCode::Char('y'), KeyModifiers::CONTROL));
    assert!(
        !state
            .settings
            .capturing_rebind
    );
    assert_eq!(
        state
            .keybinds
            .global
            .help
            .primary_label(),
        "Ctrl+y"
    );

    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.handle_key(key_mod(KeyCode::Char('c'), KeyModifiers::CONTROL)), AppAction::None);
    assert!(
        !state
            .settings
            .capturing_rebind
    );

    // Cursor editing in PromptModal, Hostlist filter, Inspector filter, and Tab 7 option editor.
    state.prompt_modal = Some(PromptModal::open(PromptKind::BlacklistDomain));
    for ch in "ac".chars()
    {
        state.handle_key(key(KeyCode::Char(ch)));
    }
    state.handle_key(key(KeyCode::Left));
    state.handle_key(key(KeyCode::Char('b')));
    state.handle_key(key(KeyCode::Home));
    state.handle_key(key(KeyCode::Delete));
    assert_eq!(
        state
            .prompt_modal
            .as_ref()
            .map(|m| m
                .input
                .as_str()),
        Some("bc")
    );
    state.prompt_modal = None;

    state.tab = ActiveTab::Run;
    state.handle_key(key(KeyCode::Char('/')));
    for ch in "tp".chars()
    {
        state.handle_key(key(KeyCode::Char(ch)));
    }
    state.handle_key(key(KeyCode::Left));
    state.handle_key(key(KeyCode::Char('c')));
    assert_eq!(
        state
            .inspector
            .filter_query,
        "tcp"
    );
    state.handle_key(key(KeyCode::Esc));

    state.tab = ActiveTab::Hostlist;
    state.handle_key(key(KeyCode::Char('/')));
    for ch in "x.com".chars()
    {
        state.handle_key(key(KeyCode::Char(ch)));
    }
    state.handle_key(key(KeyCode::Home));
    state.handle_key(key(KeyCode::Char('a')));
    assert_eq!(
        state
            .hostlist
            .filter,
        "ax.com"
    );
    state.handle_key(key(KeyCode::Enter));

    state.tab = ActiveTab::Settings;
    state
        .settings
        .focus = SettingsFocus::Options;
    state.handle_key(key(KeyCode::Down));
    state.handle_key(key(KeyCode::Enter));
    state.handle_key(key(KeyCode::Home));
    state.handle_key(key(KeyCode::Char('X')));
    assert!(
        state
            .settings
            .edit_buf
            .starts_with('X')
    );
}

/// Verifies help/packet detail modals scroll, `TCP` metadata doesn't clip, and hostlist change check detects diffs.
#[test]
fn detail_and_help_modals_scroll_and_hostlist_change_detection_works()
{
    let mut state = AppState::new(None, None, false);
    state.tab = ActiveTab::Run;
    state
        .inspector
        .push(PacketRecord {
            seq: 7,
            direction: "OUT".to_owned(),
            proto: "TCP".to_owned(),
            src: "10.0.0.2:55555".to_owned(),
            dst: "93.184.216.34:443".to_owned(),
            ttl: 64,
            fwmark: 0x4000_0000,
            iface: "enp0s31f6".to_owned(),
            payload_len: 128,
            tcp_detail: Some("seq=100 ack=200 flags=PA win=502".to_owned()),
            info: "TLS ClientHello SNI=very-long-subdomain.example.org profile=tls13_split".to_owned(),
            verdict: PacketVerdict::Desync,
            profile: Some("tls13_split".to_owned()),
            payload_preview: vec![0x41; 128],
        });
    state.handle_key(key(KeyCode::Char('d')));
    let compact_lines = render_lines(&state, 62, 18);
    assert!(
        compact_lines
            .iter()
            .any(|l| l.contains("TCP") && l.contains("flags=PA")),
        "TCP metadata line must not clip in packet detail modal"
    );
    state.handle_key(key(KeyCode::Down));
    assert_eq!(
        state
            .inspector
            .detail_scroll,
        1
    );
    handle_mouse_event(
        &mut state,
        MouseEvent { kind: MouseEventKind::ScrollUp, column: 30, row: 10, modifiers: KeyModifiers::NONE },
        Rect::new(0, 0, 62, 18),
    );
    assert_eq!(
        state
            .inspector
            .detail_scroll,
        0
    );
    state.handle_key(key(KeyCode::Esc));

    state.handle_key(key(KeyCode::Char('?')));
    let _ = render_lines(&state, 60, 14);
    handle_mouse_event(
        &mut state,
        MouseEvent { kind: MouseEventKind::ScrollDown, column: 30, row: 7, modifiers: KeyModifiers::NONE },
        Rect::new(0, 0, 60, 14),
    );
    assert_eq!(state.help_scroll, 1);
    state.handle_key(key(KeyCode::Up));
    assert_eq!(state.help_scroll, 0);
    state.handle_key(key(KeyCode::Esc));

    // Verify `h` / `l` respect nav bindings on Finder view-mode text fields and `~` expands in Lua hint note.
    state.tab = ActiveTab::Finder;
    assert_eq!(state.focused_field(), FinderField::Domains);
    state
        .finder
        .domains_input = "first.example,second.example,third.example,fourth.example,fifth.example".to_owned();
    state.handle_key(key(KeyCode::Char('l')));
    assert!(
        state
            .finder
            .text_scroll
            > 0
    );
    state
        .finder
        .lua_dir_input = "~".to_owned();
    state
        .finder
        .focus_idx = FinderField::ALL
        .iter()
        .position(|&f| f == FinderField::LuaDir)
        .expect("LuaDir index");
    state.handle_key(key(KeyCode::F(1)));
    let hint_lines = render_lines(&state, 120, 32);
    assert!(
        hint_lines
            .iter()
            .any(|l| l.contains("directory exists")),
        "LuaDir hint live note must expand `~`"
    );
    state.handle_key(key(KeyCode::Esc));

    // Verify hostlist change detection returns false when disk files stay identical.
    let dir = std::env::temp_dir().join(format!("zapret-rs-hostlist-diff-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let list_path = dir.join("autohostlist.txt");
    fs::write(&list_path, "one.example\n").expect("write list");
    state.set_active_toml(format!(
        "[[profiles]]\nname = \"p1\"\nhostlist_auto = \"{}\"\n",
        list_path.display()
    ));
    assert!(!state.refresh_autohostlist_if_changed());
    fs::write(&list_path, "one.example\ntwo.example\n").expect("update list");
    assert!(state.refresh_autohostlist_if_changed());
    assert!(!state.refresh_autohostlist_if_changed());
    let _ = fs::remove_dir_all(&dir);
}

/// Verifies header tab clicks clear active edit/detail modes identically to keyboard switching,
/// `StartDaemon` conflict guard checks active `cycle`/`speed_job`, and Speed renders cached domains.
#[test]
fn header_click_resets_edit_modes_and_daemon_guard_blocks_busy_workers()
{
    let mut state = AppState::new(None, None, false);
    state
        .finder
        .editing_text = true;
    state
        .inspector
        .filter_editing = true;
    state
        .hostlist
        .filter_editing = true;
    state
        .settings
        .editing_option = true;
    state
        .settings
        .capturing_rebind = true;

    // Clicking Tab 4 (`4: Speed`) inside top header bar row 1 resets all active edit/capture flags.
    let click_tab = |col: u16| MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: col,
        row: 1,
        modifiers: KeyModifiers::NONE,
    };
    handle_mouse_event(&mut state, click_tab(38), Rect::new(0, 0, 120, 32));
    assert_eq!(state.tab, ActiveTab::Speed);
    assert!(
        !state
            .finder
            .editing_text
    );
    assert!(
        !state
            .inspector
            .filter_editing
    );
    assert!(
        !state
            .hostlist
            .filter_editing
    );
    assert!(
        !state
            .settings
            .editing_option
    );
    assert!(
        !state
            .settings
            .capturing_rebind
    );

    // Cached `hostlist_domains_summary` drives Tab 4 target rendering cleanly.
    state.set_active_toml(
        "[[profiles]]\nfilter_tcp = [\"443\"]\nhostlist_domains = [\"speed-cached.example\"]\n".to_owned(),
    );
    let speed_lines = render_lines(&state, 120, 32);
    assert!(
        speed_lines
            .iter()
            .any(|l| l.contains("speed-cached.example")),
        "Tab 4 Speed preview must render cached hostlist domains"
    );

    // Conflict guard rejects active scan, active cycle, and active speed test.
    assert!(daemon_action_conflict(true, false, false).is_some());
    assert!(daemon_action_conflict(false, true, false).is_some());
    assert!(daemon_action_conflict(false, false, true).is_some());
    assert!(daemon_action_conflict(false, false, false).is_none());
}
