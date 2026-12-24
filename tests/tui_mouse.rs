//! Integration tests for mouse click and scroll-wheel handling across all TUI tabs.

/// Mouse and keyboard event construction for driving [`handle_mouse_event`].
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
/// Terminal frame bounds and headless `TestBackend` buffer renderer matching live TUI output.
use ratatui::{Terminal, backend::TestBackend, layout::Rect};

/// Shared packet snapshot type used when testing Tab 2 packet selection by click.
use zapret_rs::telemetry::{PacketRecord, PacketVerdict};
/// Tab 1 and Tab 4 target types used to test click selection and detail modals.
use zapret_rs::tools::{
    IpFamily, ProbeOutcome, ProbeProtocol, SpeedSample, TargetScanResult, control_target, domain_target,
};
/// Mouse handler under test.
use zapret_rs::tui::mouse::core::handle_mouse_event;
/// TUI state, tab, and panel focus enums under test.
use zapret_rs::tui::types::{ActiveTab, ConfigFocus, FinderField, FinderFocus, RunFocus};
use zapret_rs::tui::{AppState, draw_app, speed::Side};

/// Standard 120x32 terminal area used across headless mouse tests.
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

/// Builds a synthetic mouse scroll event at `(x, y)`.
fn scroll(x: u16, y: u16, down: bool) -> MouseEvent
{
    let kind = if down { MouseEventKind::ScrollDown } else { MouseEventKind::ScrollUp };
    MouseEvent { kind, column: x, row: y, modifiers: KeyModifiers::NONE }
}

/// Builds a dummy packet record for Tab 2 inspector mouse tests.
fn dummy_pkt(seq: u64) -> PacketRecord
{
    PacketRecord {
        seq,
        direction: "OUT".to_owned(),
        proto: "TCP".to_owned(),
        src: "10.0.0.2:5000".to_owned(),
        dst: "1.1.1.1:443".to_owned(),
        ttl: 64,
        fwmark: 0,
        iface: "eth0".to_owned(),
        payload_len: 100,
        tcp_detail: None,
        info: "TLS SNI=example.org".to_owned(),
        verdict: PacketVerdict::Desync,
        profile: Some("tls".to_owned()),
        payload_preview: Vec::new(),
    }
}

#[test]
fn mouse_clicks_switch_header_tabs_and_trigger_footer_help()
{
    let mut state = AppState::new(None, None, false);
    assert_eq!(state.tab, ActiveTab::Finder);

    // Header row y = 1 (`|` divider): 1:Finder [1..12], 2:Run [13..21], 3:Config [22..33], 4:Speed [34..49], 5:Status [50..61], 6:Hostlist [62..75], 7:Settings [76..89].
    handle_mouse_event(&mut state, click(15, 1), AREA);
    assert_eq!(state.tab, ActiveTab::Run);
    handle_mouse_event(&mut state, click(25, 1), AREA);
    assert_eq!(state.tab, ActiveTab::Config);
    handle_mouse_event(&mut state, click(38, 1), AREA);
    assert_eq!(state.tab, ActiveTab::Speed);
    handle_mouse_event(&mut state, click(65, 1), AREA);
    assert_eq!(state.tab, ActiveTab::Hostlist);
    handle_mouse_event(&mut state, click(79, 1), AREA);
    assert_eq!(state.tab, ActiveTab::Settings);
    handle_mouse_event(&mut state, click(3, 1), AREA);
    assert_eq!(state.tab, ActiveTab::Finder);

    // Footer row y = 31: `[?] Keys` at x = 3.
    handle_mouse_event(&mut state, click(3, 31), AREA);
    assert!(state.help_open);
    handle_mouse_event(&mut state, click(3, 31), AREA);
    assert!(!state.help_open);
}

/// Verifies Tab 1 setup row clicks and Live Scan Log wheel scrolling.
fn verify_finder_mouse_panel(state: &mut AppState)
{
    assert!(
        state
            .finder
            .prefs
            .proto_http
    );
    handle_mouse_event(state, click(10, 5), AREA);
    assert_eq!(state.focused_field(), FinderField::ProtoHttp);
    assert!(
        !state
            .finder
            .prefs
            .proto_http
    );

    for i in 0..8
    {
        state.push_finder_log(format!("line {i}"));
    }
    handle_mouse_event(state, scroll(80, 26, false), AREA);
    assert_eq!(
        state
            .focus
            .finder,
        FinderFocus::Log
    );
    assert_eq!(
        state
            .focus
            .finder_log_scroll,
        3
    );
}

#[test]
fn mouse_interacts_with_finder_run_config_and_speed_panels()
{
    let isolated_cfg =
        std::env::temp_dir().join(format!("zapret-rs-mouse-no-cfg-{}.toml", std::process::id()));
    let mut state = AppState::new(Some(isolated_cfg), None, false);

    // Tab 1: click ProtoHttp row (body starts at y=3, inner row 0=y=4 -> ProtoHttp is y=5).
    verify_finder_mouse_panel(&mut state);

    // Tab 2: inspector rows start at y = 3(body)+8(ctrl)+3(metrics)+2(border+hdr) = 16.
    state.tab = ActiveTab::Run;
    state
        .inspector
        .push(dummy_pkt(1));
    state
        .inspector
        .push(dummy_pkt(2));
    handle_mouse_event(&mut state, click(20, 17), AREA);
    assert_eq!(state.focus.run, RunFocus::Inspector);
    assert_eq!(
        state
            .inspector
            .selected,
        1
    );
    // Clicking already-selected row opens detail; inside clicks stay open, outside clicks close it.
    handle_mouse_event(&mut state, click(20, 17), AREA);
    assert!(
        state
            .inspector
            .detail_open
    );
    handle_mouse_event(&mut state, click(30, 17), AREA);
    assert!(
        state
            .inspector
            .detail_open
    );
    handle_mouse_event(&mut state, click(5, 5), AREA);
    assert!(
        !state
            .inspector
            .detail_open
    );

    // Tab 3: scroll wheel in left TOML and right nft focuses & scrolls within rendered bounds.
    state.tab = ActiveTab::Config;
    state
        .config
        .active_toml = (1..=40)
        .map(|i| format!("key_{i} = {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let short_cfg_area = Rect::new(0, 0, 120, 14);
    handle_mouse_event(&mut state, scroll(20, 6, true), short_cfg_area);
    assert_eq!(
        (
            state
                .focus
                .config,
            state
                .config
                .toml_scroll
        ),
        (ConfigFocus::Toml, 3)
    );
    handle_mouse_event(&mut state, scroll(90, 6, true), short_cfg_area);
    assert_eq!(
        (
            state
                .focus
                .config,
            state
                .focus
                .nft_scroll
        ),
        (ConfigFocus::Nft, 3)
    );

    // Tab 6: click row 1 in Auto Hostlist (body starts at y=3, header strip=3, list border=1 -> rows at y>=7).
    state.tab = ActiveTab::Hostlist;
    state
        .config
        .domain_manager_mode = zapret_rs::tools::DomainManagerMode::AutoHostlist;
    state
        .config
        .autohostlist_entries = vec!["a.example".to_owned(), "b.example".to_owned()];
    state
        .config
        .exclude_entries = vec!["skip1.example".to_owned(), "skip2.example".to_owned()];
    handle_mouse_event(&mut state, click(10, 8), AREA);
    assert_eq!(
        state
            .hostlist
            .auto_sel,
        1
    );
    handle_mouse_event(&mut state, scroll(90, 8, true), AREA);
    assert_eq!(
        state
            .hostlist
            .blacklist_sel,
        1
    );

    // Tab 4: click row 1 in Comparison Table (y = 3(body)+4(hdr)+2(border+table_hdr) + 1 = 10).
    state.tab = ActiveTab::Speed;
    state
        .speed
        .start(&[domain_target("example.com"), control_target()]);
    state
        .speed
        .record(
            Side::Before,
            0,
            SpeedSample { outcome: ProbeOutcome::Timeout, connect_ms: 0, ttfb_ms: 0, bytes_per_sec: 0 },
        );
    handle_mouse_event(&mut state, click(20, 10), AREA);
    assert_eq!(
        state
            .speed
            .selected,
        1
    );
    handle_mouse_event(&mut state, scroll(20, 10, false), AREA);
    assert_eq!(
        state
            .speed
            .selected,
        0
    );
}

/// Verifies Tab 5 (`Status`) click selection and unified `1`-row wheel steps across Tab 2/Tab 7 tables.
#[test]
fn mouse_selects_status_rows_and_scrolls_cursor_tables_by_one()
{
    let mut state = AppState::new(None, None, false);

    // Tab 5 Status: table rows start at y = 3(body) + 2(border + header) = 5 -> row 2 is y = 7.
    state.tab = ActiveTab::Status;
    state.refresh_status_checks();
    assert!(
        state
            .status
            .checks
            .len()
            >= 4
    );
    handle_mouse_event(&mut state, click(15, 7), AREA);
    assert_eq!(
        state
            .status
            .selected,
        2
    );

    // Tab 2 Run Inspector scrolls by 1 row per wheel tick.
    state.tab = ActiveTab::Run;
    for seq in 1..=5
    {
        state
            .inspector
            .push(dummy_pkt(seq));
    }
    handle_mouse_event(&mut state, scroll(20, 16, true), AREA);
    assert_eq!(
        state
            .inspector
            .selected,
        1
    );

    // Tab 7 Settings Keybinds scrolls by 1 row per wheel tick.
    state.tab = ActiveTab::Settings;
    handle_mouse_event(&mut state, scroll(80, 10, true), AREA);
    assert_eq!(
        state
            .settings
            .keybind_sel,
        1
    );
}

#[test]
fn finder_results_second_click_opens_and_closes_detail_modal()
{
    let mut state = AppState::new(None, None, false);
    state
        .finder
        .targets = vec![
        TargetScanResult {
            domain: "first.example".to_owned(),
            proto: ProbeProtocol::Http,
            ipv: IpFamily::V4,
            baseline: ProbeOutcome::Timeout,
            skipped_unblocked: false,
            tested_count: 5,
            matches: Vec::new(),
        },
        TargetScanResult {
            domain: "second.example".to_owned(),
            proto: ProbeProtocol::Tls13,
            ipv: IpFamily::V4,
            baseline: ProbeOutcome::TcpReset,
            skipped_unblocked: false,
            tested_count: 8,
            matches: Vec::new(),
        },
    ];

    // Right column starts at x=51; right[1] (Results) starts at y=6 (`3 header + 3 progress`), row headers at y=7,8 -> data row 1 is y=9.
    handle_mouse_event(&mut state, click(60, 9), AREA);
    assert_eq!(
        state
            .focus
            .finder,
        FinderFocus::Results
    );
    assert_eq!(
        state
            .focus
            .finder_results_sel,
        1
    );
    assert!(
        !state
            .finder
            .result_detail_open
    );

    // Second click on the already-selected Results row opens the detail popup.
    handle_mouse_event(&mut state, click(60, 9), AREA);
    assert!(
        state
            .finder
            .result_detail_open
    );

    handle_mouse_event(&mut state, scroll(60, 15, true), AREA);
    assert_eq!(
        state
            .finder
            .result_detail_scroll,
        1
    );

    // Inside body clicks keep popup open; clicking outside closes it.
    handle_mouse_event(&mut state, click(60, 12), AREA);
    assert!(
        state
            .finder
            .result_detail_open
    );
    handle_mouse_event(&mut state, click(5, 5), AREA);
    assert!(
        !state
            .finder
            .result_detail_open
    );
}

#[test]
fn rendered_header_tab_bounds_match_click_targets_across_widths()
{
    for (w, h, compact) in [(120u16, 32u16, false), (96u16, 24u16, true)]
    {
        let mut state = AppState::new(None, None, false);
        let mut term = Terminal::new(TestBackend::new(w, h)).expect("test backend");
        term.draw(|f| draw_app(f, &state))
            .expect("draw header");
        let buf = term
            .backend()
            .buffer();
        let row_txt: String = (0..w)
            .map(|x| buf[(x, 1)].symbol())
            .collect();
        let frame_area = Rect::new(0, 0, w, h);

        for spec in ActiveTab::SPECS
            .iter()
            .rev()
        {
            let title =
                format!("{}{}", spec.num_prefix, if compact { spec.compact_label } else { spec.short_label });
            let byte_col = row_txt
                .find(&title)
                .unwrap_or_else(|| panic!("missing rendered tab `{title}` in `{row_txt}`"));
            let start = row_txt[..byte_col]
                .chars()
                .count() as u16;
            let len = title
                .chars()
                .count() as u16;
            for x in [start, start + len / 2, start + len - 1]
            {
                handle_mouse_event(&mut state, click(x, 1), frame_area);
                assert_eq!(state.tab, spec.tab, "tab `{title}` click at x={x} width={w}");
            }
            if start + len < w && buf[(start + len, 1)].symbol() == "|"
            {
                let before = state.tab;
                handle_mouse_event(&mut state, click(start + len, 1), frame_area);
                assert_eq!(state.tab, before, "divider click must not switch tab");
            }
        }
    }
}

#[test]
fn clicking_hint_popup_body_dismisses_hint_for_session()
{
    let mut state = AppState::new(None, None, false);
    state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    assert!(
        state
            .hints
            .visible
    );
    let mut term = Terminal::new(TestBackend::new(120, 32)).expect("test backend");
    term.draw(|f| draw_app(f, &state))
        .expect("draw hint");
    let buf = term
        .backend()
        .buffer();
    let title_pos = (0..32u16)
        .find_map(|y| {
            let line: String = (0..120u16)
                .map(|x| buf[(x, y)].symbol())
                .collect();
            line.find("? Target Domains")
                .map(|b| {
                    (
                        line[..b]
                            .chars()
                            .count() as u16
                            + 2,
                        y + 1,
                    )
                })
        })
        .expect("rendered hint popup title");

    handle_mouse_event(&mut state, click(title_pos.0, title_pos.1), AREA);
    assert!(
        !state
            .hints
            .visible
    );
    assert!(
        state
            .hints
            .session_muted
    );
}
