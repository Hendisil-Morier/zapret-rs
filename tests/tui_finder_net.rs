//! Integration tests for Tab 1 `Circular Failover`, `Network Scope`, `HintId`, and Tab 2/5 network displays.

/// Path ownership for virtual config parsing tests without writing temp files.
use std::path::PathBuf;

/// Key event synthesis for stepping through Tab 1 form controls and toggling options.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
/// Headless Ratatui buffer rendering verifying UI text across Tab 1, Tab 2, and Tab 5.
use ratatui::Terminal;
/// In-memory terminal backend for deterministic Ratatui viewport frames.
use ratatui::backend::TestBackend;

/// Validates rendered `nfqws2.toml` output with `circular` + `filter_ssid` through real parser.
use zapret_rs::config::AppConfig;
/// Strategy scanning models, network scope enum, and minimal cover types for synthetic scan reports.
use zapret_rs::tools::{
    ActiveNetworkTarget, CoveredProfile, DomainScope, IpFamily, NetworkScope, ProbeOutcome, ProbeProtocol,
    ScanLevel, ScanReport, StrategyMatch, StrategySpec, TargetScanResult, TomlRenderOptions, build_catalog,
};
/// TUI state, preferences, hints resolver, renderer, and Tab 5 status checks under test.
use zapret_rs::tui::config::app_config::{DEFAULT_APP_CONFIG_TOML, parse_app_config_str};
use zapret_rs::tui::config::save::{PersistentPrefs, render_sparse_app_config_with_prefs};
use zapret_rs::tui::status::check::collect_component_statuses;
use zapret_rs::tui::{
    ActiveTab, AppState, FinderField, HintId, RemoteDaemonMeta, active_hint_id, draw_app,
    render_finder_scan_toml,
};

fn render_text(state: &AppState, width: u16, height: u16) -> String
{
    let backend = TestBackend::new(width, height);
    let mut term = Terminal::new(backend).expect("create test terminal");
    term.draw(|f| draw_app(f, state))
        .expect("draw app");
    let buf = term
        .backend()
        .buffer()
        .clone();
    (0..buf.area.height)
        .map(|y| {
            (0..buf.area.width)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn send_key(state: &mut AppState, code: KeyCode)
{
    state.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
}

#[test]
fn tab1_circular_and_network_scope_toggle_and_render_in_setup_form()
{
    let mut state = AppState::new(None, None, true);
    assert!(
        !state
            .finder
            .prefs
            .circular
    );
    assert_eq!(
        state
            .finder
            .prefs
            .network_scope,
        NetworkScope::Global
    );

    let circular_idx = FinderField::ALL
        .iter()
        .position(|&f| f == FinderField::Circular)
        .expect("Circular field present");
    let net_idx = FinderField::ALL
        .iter()
        .position(|&f| f == FinderField::NetworkScope)
        .expect("NetworkScope field present");
    state
        .finder
        .focus_idx = circular_idx;
    assert_eq!(state.focused_field(), FinderField::Circular);

    send_key(&mut state, KeyCode::Char(' '));
    assert!(
        state
            .finder
            .prefs
            .circular
    );

    state
        .finder
        .focus_idx = net_idx;
    assert_eq!(state.focused_field(), FinderField::NetworkScope);
    send_key(&mut state, KeyCode::Enter);
    assert_eq!(
        state
            .finder
            .prefs
            .network_scope,
        NetworkScope::CurrentSsid
    );
    send_key(&mut state, KeyCode::Enter);
    assert_eq!(
        state
            .finder
            .prefs
            .network_scope,
        NetworkScope::CurrentIface
    );
    send_key(&mut state, KeyCode::Enter);
    assert_eq!(
        state
            .finder
            .prefs
            .network_scope,
        NetworkScope::CurrentGateway
    );

    let rendered = render_text(&state, 120, 32);
    assert!(rendered.contains("Failover     : [x]"));
    assert!(rendered.contains("Network Scope: Current Gateway MAC"));
}

#[test]
fn finder_prefs_circular_and_network_scope_persist_through_config_toml()
{
    let cfg_path = PathBuf::from("/tmp/zapret-finder-net-test-config.toml");
    let (defaults, _) =
        parse_app_config_str(DEFAULT_APP_CONFIG_TOML, cfg_path.clone(), None).expect("parse default config");
    assert!(
        !defaults
            .finder
            .circular
    );
    assert_eq!(
        defaults
            .finder
            .network_scope,
        NetworkScope::Global
    );

    let mut state = AppState::from_startup_config(defaults, None);
    state
        .finder
        .prefs
        .circular = true;
    state
        .finder
        .prefs
        .network_scope = NetworkScope::CurrentSsid;

    let prefs = state.finder_prefs();
    let saved = render_sparse_app_config_with_prefs(
        zapret_rs::tui::AppRootOptions::default(),
        PersistentPrefs { finder: Some(&prefs), hints: None, autohostlist_debug: None },
        None,
        None,
        &zapret_rs::tui::Keybinds::default(),
    )
    .expect("render sparse config");
    assert!(saved.contains("circular = true"));
    assert!(saved.contains("network_scope = \"CurrentSsid\""));

    let (reparsed, _) = parse_app_config_str(&saved, cfg_path, None).expect("reparse saved config");
    assert!(
        reparsed
            .finder
            .circular
    );
    assert_eq!(
        reparsed
            .finder
            .network_scope,
        NetworkScope::CurrentSsid
    );
}

#[test]
fn render_finder_scan_toml_applies_circular_and_network_scope()
{
    let cat = build_catalog(ProbeProtocol::Tls13, ScanLevel::Standard, IpFamily::V4);
    let pick = |family: &str| -> StrategySpec {
        cat.iter()
            .find(|s| s.family == family)
            .expect("catalog family present")
            .clone()
    };
    let tls_strats = [pick("multisplit"), pick("tls_rec_split"), pick("fake")];

    let report = ScanReport {
        targets: vec![TargetScanResult {
            domain: "blocked.example".to_owned(),
            proto: ProbeProtocol::Tls13,
            ipv: IpFamily::V4,
            baseline: ProbeOutcome::Timeout,
            skipped_unblocked: false,
            tested_count: 3,
            matches: vec![
                StrategyMatch { strategy: tls_strats[0].clone(), latency_ms: 40 },
                StrategyMatch { strategy: tls_strats[1].clone(), latency_ms: 55 },
                StrategyMatch { strategy: tls_strats[2].clone(), latency_ms: 70 },
            ],
        }],
        cover: vec![CoveredProfile {
            strategy: tls_strats[0].clone(),
            domains: vec!["blocked.example".to_owned()],
            avg_latency_ms: 40,
        }],
        interrupted: false,
    };

    let target = ActiveNetworkTarget {
        mode: NetworkScope::CurrentSsid,
        iface: None,
        ssid: Some("CoffeeWiFi".to_owned()),
        gateway_mac: None,
    };
    let opts = TomlRenderOptions::default();
    let toml_out = render_finder_scan_toml(&report, &opts, true, DomainScope::AutoHostlist, Some(&target));

    assert!(toml_out.contains("circular"));
    assert!(toml_out.contains("filter_ssid = [\"CoffeeWiFi\"]"));
    assert!(toml_out.contains("hostlist_auto = \"autohostlist.txt\""));

    let parsed = AppConfig::from_toml_str(&toml_out, None)
        .expect("rendered circular + network TOML validates cleanly");
    assert_eq!(
        parsed
            .profiles
            .len(),
        1
    );
}

#[test]
fn active_hint_resolves_circular_and_network_scope_and_tab2_tab5_show_network()
{
    let mut state = AppState::new(None, None, true);

    state
        .finder
        .focus_idx = FinderField::ALL
        .iter()
        .position(|&f| f == FinderField::Circular)
        .expect("Circular index");
    assert_eq!(active_hint_id(&state), Some(HintId::FinderCircular));

    state
        .finder
        .focus_idx = FinderField::ALL
        .iter()
        .position(|&f| f == FinderField::NetworkScope)
        .expect("NetworkScope index");
    assert_eq!(active_hint_id(&state), Some(HintId::FinderNetworkScope));

    state
        .run
        .remote_meta = Some(RemoteDaemonMeta {
        socket_path: PathBuf::from("/tmp/zapret-test.sock"),
        daemon_version: "2.8.2".to_owned(),
        pid: 4242,
        qnum: 200,
        fwmark: 0x4000_0000,
        intercept: true,
        profile_names: vec!["tls13".to_owned()],
        config_path: None,
        active_network: Some("CoffeeWiFi via wlan0 | gw aa:bb:cc:dd:ee:ff".to_owned()),
    });
    state.tab = ActiveTab::Run;
    let run_screen = render_text(&state, 120, 32);
    assert!(run_screen.contains("Active Network: CoffeeWiFi via wlan0 | gw aa:bb:cc:dd:ee:ff"));

    let checks = collect_component_statuses(&state);
    let net_row = checks
        .iter()
        .find(|c| c.name == "Active Network")
        .expect("Active Network check present on Tab 5");
    assert_eq!(net_row.summary, "CoffeeWiFi via wlan0 | gw aa:bb:cc:dd:ee:ff");
}
