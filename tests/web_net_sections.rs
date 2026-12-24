//! Web UI and TUI Tab 6 per-network section badge, section-exact mutation, and scan payload tests.

/// Filesystem fixtures for isolated `nfqws2.toml` and sectioned `autohostlist.txt` files.
use std::fs;

/// Keyboard event builder driving Tab 6 row selection and section-targeted deletion.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
/// Headless Ratatui terminal renderer checking Tab 6 `[ssid:...]` and `[global]` badges.
use ratatui::Terminal;
/// In-memory terminal backend for deterministic Ratatui screen snapshots.
use ratatui::backend::TestBackend;

/// Sectioned `autohostlist.txt` reader verifying on-disk preservation of untouched sections.
use zapret_rs::lists::read_sectioned_hostlist_entries;
/// Web UI section JSON views, section-exact mutator, and scan payload under test.
use zapret_rs::tools::web::domains_api::{
    autohostlist_sections_json, build_autohostlist_web_views, mutate_web_auto_domain,
};
/// Web scan payload verified for `circular` and `network_scope` deserialization defaults.
use zapret_rs::tools::web::scan_job::ScanStartPayload;
/// Offline Tab 6 deletion helper executing side-effectful `DeleteSelectedDomain` actions in tests.
use zapret_rs::tui::hostlist::state::delete_selected_hostlist_offline;
/// TUI application state, action enum, active tab selector, and frame renderer under test.
use zapret_rs::tui::{ActiveTab, AppAction, AppState, draw_app};

/// Renders `state` into a plain-text viewport snapshot of `width` by `height`.
fn render_tui(state: &AppState, width: u16, height: u16) -> String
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

#[test]
fn web_domains_api_reports_sections_and_deletes_within_exact_section()
{
    let dir = std::env::temp_dir().join(format!("zapret-web-sections-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("autohostlist.txt");
    fs::write(
        &path,
        "Plain.example\n[ssid:Home5G]\nplain.example\nhome.example\n[gw:aa:bb:cc:dd:ee:ff]\nwork.example\n",
    )
    .expect("write fixture");

    let paths = vec![path.clone()];
    let json = autohostlist_sections_json(&paths);
    assert_eq!(json["plain.example"], serde_json::json!(["global", "ssid:Home5G"]));
    assert_eq!(json["home.example"], serde_json::json!(["ssid:Home5G"]));
    assert_eq!(json["work.example"], serde_json::json!(["gw:aa:bb:cc:dd:ee:ff"]));

    let (_, entries_json, _) = build_autohostlist_web_views(&paths);
    assert_eq!(
        entries_json
            .as_array()
            .expect("entries array")
            .len(),
        4
    );

    mutate_web_auto_domain(&paths, "plain.example", Some("ssid:Home5G"), false)
        .expect("remove plain.example only from ssid:Home5G");
    let remaining = read_sectioned_hostlist_entries(&path);
    assert_eq!(remaining.len(), 3);
    assert!(
        remaining
            .iter()
            .any(|e| e
                .section
                .is_none()
                && e.domain == "Plain.example")
    );
    assert!(
        !remaining
            .iter()
            .any(|e| e
                .section
                .as_deref()
                == Some("ssid:Home5G")
                && e.domain
                    .eq_ignore_ascii_case("plain.example"))
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tui_tab6_renders_section_badges_and_deletes_selected_section_entry_only()
{
    let dir = std::env::temp_dir().join(format!("zapret-tab6-sections-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let auto_path = dir.join("autohostlist.txt");
    let cfg_path = dir.join("nfqws2.toml");
    fs::write(&auto_path, "shared.example\n[ssid:Home5G]\nshared.example\ncafe.example\n")
        .expect("write sectioned autohostlist");
    let toml_text = r#"qnum = 200
fwmark = 0x40000000

[[profiles]]
name = "tls_home"
filter_ssid = ["Home5G"]
hostlist_auto = "autohostlist.txt"

[[profiles]]
name = "tls_global"
hostlist_auto = "autohostlist.txt"
"#;
    fs::write(&cfg_path, toml_text).expect("write nfqws2.toml");

    let mut state = AppState::new(Some(cfg_path), None, true);
    state.set_active_toml(toml_text.to_owned());
    state.tab = ActiveTab::Hostlist;

    let screen = render_tui(&state, 120, 28);
    assert!(screen.contains("shared.example") && screen.contains("[global]"));
    assert!(screen.contains("[ssid:Home5G]"));

    // Select row 1 (`shared.example [ssid:Home5G]`) and press 'd' to delete only that section's row.
    state.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(
        state.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE)),
        AppAction::DeleteSelectedDomain
    );
    delete_selected_hostlist_offline(&mut state);

    let remaining = read_sectioned_hostlist_entries(&auto_path);
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].section, None);
    assert_eq!(remaining[0].domain, "shared.example");
    assert_eq!(
        remaining[1]
            .section
            .as_deref(),
        Some("ssid:Home5G")
    );
    assert_eq!(remaining[1].domain, "cafe.example");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_start_payload_accepts_circular_and_network_scope_with_defaults()
{
    let full: ScanStartPayload =
        serde_json::from_str(r#"{"domains":["a.example"],"circular":true,"network_scope":"ssid"}"#)
            .expect("parse full payload");
    assert!(full.circular);
    assert_eq!(
        full.network_scope
            .as_deref(),
        Some("ssid")
    );

    let minimal: ScanStartPayload =
        serde_json::from_str(r#"{"domains":["a.example"]}"#).expect("parse minimal");
    assert!(!minimal.circular);
    assert!(
        minimal
            .network_scope
            .is_none()
    );
}
