//! Render-aligned headless `TestBackend` tests verifying modal and viewport mouse hit-testing.

/// Keyboard and mouse events driving rendered TUI overlays.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
/// Terminal buffer renderer verifying exact drawn chip and modal coordinates.
use ratatui::{Terminal, backend::TestBackend, layout::Rect};

/// Packet record builder helpers for Tab 2 Inspector focus-gate checks.
use zapret_rs::telemetry::{PacketRecord, PacketVerdict};
/// Tab 1 target struct for Results focus-gate checks.
use zapret_rs::tools::{IpFamily, ProbeOutcome, ProbeProtocol, TargetScanResult};
/// Mouse handler, action enum, and state types under test.
use zapret_rs::tui::{
    AppState, AuthModal, ModalPurpose, PromptKind, PromptModal, draw_app,
    mouse::handle_mouse_event,
    types::{ActiveTab, AppAction, FinderFocus, RunFocus},
};

/// Standard 120x32 terminal area used for render-to-mouse alignment tests.
const AREA: Rect = Rect { x: 0, y: 0, width: 120, height: 32 };

/// Builds a synthetic left mouse button down event at `(x, y)`.
fn click(x: u16, y: u16) -> MouseEvent
{
    MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: x,
        row: y,
        modifiers: KeyModifiers::NONE,
    }
}

/// Renders `state` at `120x32` and returns the `(column, row)` of the first `needle` match.
fn find_rendered(state: &AppState, needle: &str) -> (u16, u16)
{
    let mut term = Terminal::new(TestBackend::new(AREA.width, AREA.height)).expect("test backend");
    term.draw(|f| draw_app(f, state))
        .expect("draw app");
    let buf = term
        .backend()
        .buffer();
    (0..AREA.height)
        .find_map(|y| {
            let line: String = (0..AREA.width)
                .map(|x| buf[(x, y)].symbol())
                .collect();
            line.find(needle)
                .map(|b| {
                    (
                        line[..b]
                            .chars()
                            .count() as u16,
                        y,
                    )
                })
        })
        .unwrap_or_else(|| panic!("missing rendered substring `{needle}`"))
}

/// Verifies clicking rendered `AuthModal`, `PromptModal`, and `KeybindsModal` chips and outside bounds.
#[test]
fn rendered_modal_chips_and_outside_clicks_behave_accurately()
{
    let mut state = AppState::new(None, None, false);

    // AuthModal: inside body keeps open, [Enter] submits, outside click cancels.
    state.modal =
        Some(AuthModal::confirm(ModalPurpose::ConfirmSpeedTest, "Run before/after speed test".to_owned()));
    let (bx, by) = find_rendered(&state, "Run Speed Test");
    assert_eq!(handle_mouse_event(&mut state, click(bx, by.saturating_sub(2)), AREA), AppAction::None);
    assert!(
        state
            .modal
            .is_some()
    );
    assert_eq!(handle_mouse_event(&mut state, click(bx, by), AREA), AppAction::RunSpeedTest);
    assert!(
        state
            .modal
            .is_none()
    );

    state.modal = Some(AuthModal::confirm(ModalPurpose::ConfirmStopDaemon, "Stop daemon".to_owned()));
    assert_eq!(handle_mouse_event(&mut state, click(2, 2), AREA), AppAction::None);
    assert!(
        state
            .modal
            .is_none()
    );

    // PromptModal (`LaunchWebUi`): clicking `[l] Localhost only` sets bind to loopback and submits.
    state.prompt_modal = Some(PromptModal::open(PromptKind::LaunchWebUi));
    let (lx, ly) = find_rendered(&state, "[l] Localhost only");
    assert_eq!(handle_mouse_event(&mut state, click(lx + 1, ly), AREA), AppAction::SubmitPrompt);
    assert_eq!(
        state
            .prompt_modal
            .as_ref()
            .map(|p| p
                .input
                .as_str()),
        Some("local")
    );
    assert_eq!(handle_mouse_event(&mut state, click(2, 2), AREA), AppAction::None);
    assert!(
        state
            .prompt_modal
            .is_none()
    );

    // KeybindsModal: inside click keeps open; Close chip dismisses.
    state.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert!(state.help_open);
    let (cx, cy) = find_rendered(&state, "Close");
    handle_mouse_event(&mut state, click(cx, cy.saturating_sub(3)), AREA);
    assert!(state.help_open);
    handle_mouse_event(&mut state, click(cx, cy), AREA);
    assert!(!state.help_open);
}

#[test]
fn setup_scroll_preserves_edit_and_unfocused_row0_click_does_not_ambush_modal()
{
    let mut state = AppState::new(None, None, false);

    // Clicking Domains twice enters edit mode; wheel scroll over Setup preserves active edit.
    handle_mouse_event(&mut state, click(10, 4), AREA);
    handle_mouse_event(&mut state, click(10, 4), AREA);
    assert!(
        state
            .finder
            .editing_text
    );
    handle_mouse_event(
        &mut state,
        MouseEvent { kind: MouseEventKind::ScrollDown, column: 10, row: 6, modifiers: KeyModifiers::NONE },
        AREA,
    );
    assert!(
        state
            .finder
            .editing_text
    );
    assert_eq!(
        state
            .finder
            .focus_idx,
        0
    );

    // Unfocused click on Tab 1 Results row 0 focuses & selects row 0 without opening detail modal.
    state
        .finder
        .targets
        .push(TargetScanResult {
            domain: "blocked.example".to_owned(),
            proto: ProbeProtocol::Tls13,
            ipv: IpFamily::V4,
            baseline: ProbeOutcome::TcpReset,
            skipped_unblocked: false,
            tested_count: 4,
            matches: Vec::new(),
        });
    handle_mouse_event(&mut state, click(60, 8), AREA);
    assert_eq!(
        state
            .focus
            .finder,
        FinderFocus::Results
    );
    assert!(
        !state
            .finder
            .result_detail_open
    );
    handle_mouse_event(&mut state, click(60, 8), AREA);
    assert!(
        state
            .finder
            .result_detail_open
    );

    // Unfocused click on Tab 2 Inspector row 0 (from Log focus) focuses without opening detail modal.
    state.tab = ActiveTab::Run;
    state
        .focus
        .run = RunFocus::Log;
    state
        .inspector
        .push(PacketRecord {
            seq: 1,
            direction: "OUT".to_owned(),
            proto: "TCP".to_owned(),
            src: "10.0.0.2:5000".to_owned(),
            dst: "1.1.1.1:443".to_owned(),
            ttl: 64,
            fwmark: 0,
            iface: "eth0".to_owned(),
            payload_len: 64,
            tcp_detail: None,
            info: "TLS".to_owned(),
            verdict: PacketVerdict::Pass,
            profile: None,
            payload_preview: Vec::new(),
        });
    handle_mouse_event(&mut state, click(20, 15), AREA);
    assert_eq!(
        state
            .focus
            .run,
        RunFocus::Inspector
    );
    assert!(
        !state
            .inspector
            .detail_open
    );

    // Tab 3 Config scroll clamps to rendered document bounds.
    state.tab = ActiveTab::Config;
    state
        .config
        .active_toml = "a = 1\nb = 2\nc = 3".to_owned();
    for _ in 0..10
    {
        handle_mouse_event(
            &mut state,
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 20,
                row: 10,
                modifiers: KeyModifiers::NONE,
            },
            AREA,
        );
    }
    assert_eq!(
        state
            .config
            .toml_scroll,
        0
    );
}
