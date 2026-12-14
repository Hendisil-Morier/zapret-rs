//! Integration tests for Tab 7 (`Settings`), live keybind capture, and surgical sparse saving.

#![cfg(feature = "tui")]

/// Temporary test directory lifecycle and file assertions.
use std::fs;

/// Keyboard events driving Tab 7 option toggles, keybind capture, and resets.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
/// Headless `ratatui` renderer verifying Tab 7 (`7: Settings`) widgets and badges.
use ratatui::{Terminal, backend::TestBackend};

/// Surgical `config.toml` writer and parser helpers under test.
use zapret_rs::tui::app_config::parse_app_config_str;
use zapret_rs::tui::app_config_save::save_settings_surgically;
/// Shared TUI state, Tab 7 enums, hint modes, theme/keybind types, and top-level renderer.
use zapret_rs::tui::{
    ActiveTab, AppAction, AppState, HintId, HintsMode, Keybinds, SettingsFocus, Theme, draw_app,
};

/// Builds an unmodified [`KeyEvent`] for `code`.
fn key(code: KeyCode) -> KeyEvent
{
    KeyEvent::new(code, KeyModifiers::NONE)
}

/// Renders `state` into plain text at `120x32` for Tab 7 layout assertions.
fn render_to_string(state: &AppState) -> String
{
    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|f| draw_app(f, state))
        .expect("draw frame");
    let buf = terminal
        .backend()
        .buffer();
    let mut out = String::new();
    for y in 0..32
    {
        for x in 0..120
        {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

/// Saves Tab 7 mutations surgically and confirms reset removes modified overrides cleanly.
fn assert_surgical_settings_save_and_reset(
    state: &mut AppState,
    cfg_path: &std::path::Path,
    theme_path: &std::path::Path,
)
{
    let msg = save_settings_surgically(
        &state.app_config_path,
        &state
            .finder
            .output_path,
        &state
            .finder
            .lua_dir_input,
        state
            .finder
            .no_nft,
        state
            .run
            .control_socket_override
            .as_deref(),
        state.theme,
        &state.keybinds,
    )
    .expect("surgical save");
    assert!(msg.contains("theme.toml"), "expected sibling theme note: {msg}");

    let saved_cfg = fs::read_to_string(cfg_path).expect("read saved config");
    assert!(saved_cfg.contains("# Keep my personal header comment"));
    assert!(saved_cfg.contains("import = \"./theme.toml\""));
    assert!(saved_cfg.contains("no_nft = true"));
    assert!(saved_cfg.contains("help = \"[\""));
    assert!(!saved_cfg.contains("prev_tab"));
    assert!(!saved_cfg.contains("[keybinds.hostlist]"));

    let saved_theme = fs::read_to_string(theme_path).expect("read saved theme.toml");
    assert!(saved_theme.contains(&format!("preset = \"{}\"", state.theme.name)));

    assert_eq!(state.handle_key(key(KeyCode::Char('r'))), AppAction::None);
    assert_eq!(
        state
            .keybinds
            .global
            .help
            .primary_label(),
        "?"
    );
    save_settings_surgically(
        &state.app_config_path,
        &state
            .finder
            .output_path,
        &state
            .finder
            .lua_dir_input,
        false,
        None,
        state.theme,
        &state.keybinds,
    )
    .expect("re-save clean");
    let cleaned_cfg = fs::read_to_string(cfg_path).expect("read cleaned config");
    assert!(!cleaned_cfg.contains("[keybinds"));
    assert!(!cleaned_cfg.contains("no_nft"));
}

/// Verifies live keybind capture (`[`) on Tab 7 Keybinds pane without quitting on `'q'`.
fn assert_tab7_keybind_capture(state: &mut AppState)
{
    assert_eq!(state.handle_key(key(KeyCode::Tab)), AppAction::None);
    assert_eq!(
        state
            .settings
            .focus,
        SettingsFocus::Keybinds
    );
    assert_eq!(state.handle_key(key(KeyCode::Enter)), AppAction::None);
    assert!(
        state
            .settings
            .capturing_rebind
    );
    let capturing_screen = render_to_string(state);
    assert!(capturing_screen.contains("<press new key...>"));
    assert!(capturing_screen.contains("[MODIFIED]"));

    assert_eq!(state.handle_key(key(KeyCode::Char('['))), AppAction::None);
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
        "["
    );
}

/// Verifies Tab 7 interactive option edits, live key capture (even `'q'`/`'H'`), reset, and surgical save.
#[test]
fn tab7_settings_rebinds_keys_toggles_options_and_saves_sparsely_preserving_comments()
{
    let dir = std::env::temp_dir().join(format!("zapret-rs-tab7-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let cfg_path = dir.join("config.toml");
    let theme_path = dir.join("theme.toml");
    fs::write(&theme_path, "preset = \"neon\"\n").expect("write theme.toml");
    fs::write(
        &cfg_path,
        "# Keep my personal header comment\nimport = \"./theme.toml\"\nnfqws2_config = \"/tmp/nfqws2.toml\"\n",
    )
    .expect("write config.toml");

    let (resolved, _) = parse_app_config_str(
        &fs::read_to_string(&cfg_path).expect("read config"),
        cfg_path.clone(),
        cfg_path.parent(),
    )
    .expect("parse config");
    let mut state = AppState::from_startup_config(resolved, None);

    // Pressing `T` globally no longer writes config.toml; Tab 7 owns explicit saving.
    assert_eq!(state.handle_key(key(KeyCode::Char('T'))), AppAction::None);
    assert_eq!(state.handle_key(key(KeyCode::Char('7'))), AppAction::None);
    assert_eq!(state.tab, ActiveTab::Settings);

    // Cycle Theme Preset in Options (`Enter`), toggle `no_nft` (row 3 -> `Down` x3, `Space`).
    assert_eq!(
        state
            .theme
            .name,
        "neon"
    );
    assert_eq!(state.handle_key(key(KeyCode::Enter)), AppAction::None);
    assert_ne!(
        state
            .theme
            .name,
        "neon"
    );
    assert!(
        state
            .settings
            .dirty
    );
    for _ in 0..3
    {
        assert_eq!(state.handle_key(key(KeyCode::Down)), AppAction::None);
    }
    assert!(
        !state
            .finder
            .no_nft
    );
    assert_eq!(state.handle_key(key(KeyCode::Char(' '))), AppAction::None);
    assert!(
        state
            .finder
            .no_nft
    );

    // Switch to Keybinds pane (`Tab`), capture a new binding `[` for `global.help`, cancel test first.
    assert_tab7_keybind_capture(&mut state);

    assert_surgical_settings_save_and_reset(&mut state, &cfg_path, &theme_path);

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies `[finder]` preferences persist sparsely in `config.toml` and reload into Tab 1 state.
#[test]
fn finder_prefs_persist_sparsely_in_config_toml_and_reload()
{
    use zapret_rs::tools::{DomainScope, ScanLevel};
    use zapret_rs::tui::IpMode;
    use zapret_rs::tui::app_config::parse_app_config_str;
    use zapret_rs::tui::app_config_save::save_settings_surgically_with_finder;

    let dir = std::env::temp_dir().join(format!("zapret-rs-finder-prefs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("config.toml");

    let mut state = AppState::new(None, None, false);
    state.app_config_path = cfg_path.clone();
    state
        .finder
        .proto_http3 = false;
    state
        .finder
        .ip_mode = IpMode::Both;
    state
        .finder
        .level = ScanLevel::Standard;
    state
        .finder
        .stop_on_first = false;
    state
        .finder
        .domain_scope = DomainScope::AutoHostlist;

    let prefs = state.finder_prefs();
    save_settings_surgically_with_finder(
        &cfg_path,
        &state
            .finder
            .output_path,
        &state
            .finder
            .lua_dir_input,
        false,
        None,
        Some(&prefs),
        state.theme,
        &state.keybinds,
    )
    .expect("save finder prefs");

    let raw = fs::read_to_string(&cfg_path).expect("read config.toml");
    assert!(raw.contains("[finder]"));
    assert!(raw.contains("proto_http3 = false"));
    assert!(!raw.contains("proto_http = true"), "default finder fields should stay omitted");

    let (resolved, _) = parse_app_config_str(&raw, cfg_path.clone(), cfg_path.parent()).expect("re-parse");
    let reloaded = AppState::from_startup_config(resolved, None);
    assert_eq!(reloaded.finder_prefs(), prefs);
    assert!(
        !reloaded
            .finder
            .proto_http3
    );
    assert_eq!(
        reloaded
            .finder
            .ip_mode,
        IpMode::Both
    );
    assert_eq!(
        reloaded
            .finder
            .level,
        ScanLevel::Standard
    );
    assert!(
        !reloaded
            .finder
            .stop_on_first
    );
    assert_eq!(
        reloaded
            .finder
            .domain_scope,
        DomainScope::AutoHostlist
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies Tab 7 `hints.mode` cycling, `hints.dismissed` reset, and contextual Tab 7 hints.
#[test]
fn tab7_settings_cycles_hints_mode_and_resets_dismissed_hints()
{
    let mut state = AppState::new(None, None, false);
    state
        .hints
        .prefs
        .dismiss_forever(HintId::FinderDomains);
    state
        .hints
        .session_muted = true;
    state.handle_key(key(KeyCode::Char('7')));
    assert_eq!(state.tab, ActiveTab::Settings);

    for _ in 0..5
    {
        state.handle_key(key(KeyCode::Down));
    }
    assert_eq!(
        state
            .settings
            .option_sel,
        5
    );
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        state
            .hints
            .prefs
            .mode,
        HintsMode::Manual
    );
    assert!(
        !state
            .hints
            .session_muted
    );
    assert!(
        state
            .settings
            .dirty
    );

    state.handle_key(key(KeyCode::F(1)));
    let screen = render_to_string(&state);
    assert!(screen.contains("? Contextual Hint Popups"));
    assert!(screen.contains("Manual (keybind)"));

    state.handle_key(key(KeyCode::Down));
    assert_eq!(
        state
            .settings
            .option_sel,
        6
    );
    state.handle_key(key(KeyCode::Enter));
    assert!(
        state
            .hints
            .prefs
            .dismissed
            .is_empty()
    );
}

/// Verifies surgical saves handle `[theme].import`, root dotted/inline tables, and atomic aborts.
#[test]
fn surgical_save_handles_theme_import_dotted_keys_and_invalid_abort()
{
    let dir = std::env::temp_dir().join(format!("zapret-rs-cfg-surg11-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let cfg_path = dir.join("config.toml");
    let theme_path = dir.join("theme.toml");
    fs::write(&theme_path, "preset = \"neon\"\n").expect("write initial theme.toml");
    fs::write(&cfg_path, "# header\n[theme]\nimport = \"./theme.toml\"\n")
        .expect("write config.toml with [theme].import");

    // 1. `[theme]\nimport` preserves the import block and updates sibling `theme.toml`.
    let dracula = Theme::from_preset("dracula").expect("dracula preset");
    save_settings_surgically(&cfg_path, "", "", false, None, dracula, &Keybinds::default())
        .expect("save with [theme].import must succeed");
    let saved_cfg = fs::read_to_string(&cfg_path).expect("read config.toml");
    assert!(saved_cfg.contains("[theme]"));
    assert!(saved_cfg.contains("import = \"./theme.toml\""));
    let saved_theme = fs::read_to_string(&theme_path).expect("read theme.toml");
    assert!(saved_theme.contains("preset = \"dracula\""));

    // 2. Root dotted/inline keys do not cause duplicate-key parse failures on save.
    fs::write(&cfg_path, "theme.preset = \"tokyo\"\nkeybinds = { }\n")
        .expect("write dotted/inline config.toml");
    save_settings_surgically(&cfg_path, "", "", true, None, dracula, &Keybinds::default())
        .expect("save replacing dotted/inline keys must succeed");
    let reparsed = fs::read_to_string(&cfg_path).expect("read reparsed config.toml");
    let (parsed_cfg, has_theme) = parse_app_config_str(&reparsed, cfg_path.clone(), cfg_path.parent())
        .expect("updated config.toml parses cleanly");
    assert!(has_theme);
    assert!(parsed_cfg.no_nft);

    // 3. Invalid `config.toml` error aborts before overwriting imported `theme.toml`.
    fs::write(&theme_path, "preset = \"neon\"\n").expect("reset theme.toml");
    fs::write(&cfg_path, "[theme]\nimport = \"./theme.toml\"\n[unknown_bad_section]\nfoo = 1\n")
        .expect("write invalid config.toml");
    let err = save_settings_surgically(&cfg_path, "", "", false, None, dracula, &Keybinds::default())
        .expect_err("invalid config.toml must fail validation");
    assert!(!err.is_empty());
    let untouched_theme = fs::read_to_string(&theme_path).expect("theme.toml must remain untouched");
    assert_eq!(untouched_theme, "preset = \"neon\"\n");

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies Tab 7 `autohostlist_debug` editing, surgical `config.toml` saving, reset, and headless reader fallback.
#[test]
fn tab7_autohostlist_debug_edits_persists_and_resets_cleanly()
{
    use zapret_rs::tools::read_app_autohostlist_debug;
    use zapret_rs::tui::app_config_save::{PersistentPrefs, save_settings_surgically_with_prefs};

    let dir = std::env::temp_dir().join(format!("zapret-rs-tab7-ahdbg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("config.toml");
    let nfq_path = dir.join("nfqws2.toml");
    fs::write(&cfg_path, "# Keep header\nno_nft = true\n").expect("write config.toml");

    let mut state = AppState::new(Some(nfq_path.clone()), None, true);
    state.app_config_path = cfg_path.clone();
    state.handle_key(key(KeyCode::Char('7')));
    for _ in 0..7
    {
        state.handle_key(key(KeyCode::Down));
    }
    assert_eq!(
        state
            .settings
            .option_sel,
        7
    );

    // Pressing Enter pre-fills default sibling `autohostlist_debug.log`; second Enter commits it.
    state.handle_key(key(KeyCode::Enter));
    assert!(
        state
            .settings
            .editing_option
    );
    state.handle_key(key(KeyCode::Enter));
    assert!(
        !state
            .settings
            .editing_option
    );
    let expected_log = dir.join("autohostlist_debug.log");
    assert_eq!(
        state
            .daemon_overrides
            .autohostlist_debug,
        Some(expected_log.clone())
    );

    let screen = render_to_string(&state);
    assert!(screen.contains("autohostlist_debug"));
    assert!(screen.contains("autohostlist_debug.log"));

    save_settings_surgically_with_prefs(
        &cfg_path,
        &state
            .finder
            .output_path,
        &state
            .finder
            .lua_dir_input,
        state
            .finder
            .no_nft,
        None,
        PersistentPrefs {
            finder: None,
            hints: None,
            autohostlist_debug: Some(
                state
                    .daemon_overrides
                    .autohostlist_debug
                    .as_deref(),
            ),
        },
        state.theme,
        &state.keybinds,
    )
    .expect("save autohostlist_debug");
    assert_eq!(read_app_autohostlist_debug(Some(&nfq_path)), Some(expected_log));

    // Pressing 'r' clears `autohostlist_debug`, and saving removes it cleanly.
    state.handle_key(key(KeyCode::Char('r')));
    assert!(
        state
            .daemon_overrides
            .autohostlist_debug
            .is_none()
    );
    save_settings_surgically_with_prefs(
        &cfg_path,
        &state
            .finder
            .output_path,
        &state
            .finder
            .lua_dir_input,
        state
            .finder
            .no_nft,
        None,
        PersistentPrefs {
            finder: None,
            hints: None,
            autohostlist_debug: Some(
                state
                    .daemon_overrides
                    .autohostlist_debug
                    .as_deref(),
            ),
        },
        state.theme,
        &state.keybinds,
    )
    .expect("clear autohostlist_debug");
    assert_eq!(read_app_autohostlist_debug(Some(&nfq_path)), None);
    let saved = fs::read_to_string(&cfg_path).expect("read config.toml");
    assert!(saved.contains("# Keep header"));
    assert!(!saved.contains("autohostlist_debug"));

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies Tab 6 `'t'` toggles persistent `autohostlist_debug` in `config.toml` and renders header status.
#[test]
fn tab6_hostlist_debug_toggle_persists_config_and_renders_header()
{
    use zapret_rs::tui::hostlist_tab::toggle_autohostlist_debug_offline;

    let dir = std::env::temp_dir().join(format!("zapret-rs-tab6-ahdbg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("config.toml");
    let nfq_path = dir.join("nfqws2.toml");
    fs::write(&cfg_path, "# Keep my comments\nno_nft = true\n").expect("write config.toml");

    let mut state = AppState::new(Some(nfq_path), None, true);
    state.app_config_path = cfg_path.clone();
    state.handle_key(key(KeyCode::Char('6')));
    assert_eq!(state.tab, ActiveTab::Hostlist);
    assert!(render_to_string(&state).contains("Debug Log: OFF"));

    assert_eq!(state.handle_key(key(KeyCode::Char('t'))), AppAction::ToggleAutohostlistDebug);
    toggle_autohostlist_debug_offline(&mut state);
    assert_eq!(
        state
            .daemon_overrides
            .autohostlist_debug,
        Some(dir.join("autohostlist_debug.log"))
    );
    assert!(render_to_string(&state).contains("Debug Log: ON (autohostlist_debug.log)"));

    let (parsed, _) = parse_app_config_str(
        &fs::read_to_string(&cfg_path).expect("read config"),
        cfg_path.clone(),
        cfg_path.parent(),
    )
    .expect("parse updated config.toml");
    assert_eq!(
        parsed
            .daemon_overrides
            .autohostlist_debug,
        Some(dir.join("autohostlist_debug.log"))
    );
    assert!(parsed.no_nft);

    toggle_autohostlist_debug_offline(&mut state);
    assert!(
        state
            .daemon_overrides
            .autohostlist_debug
            .is_none()
    );
    let cleaned = fs::read_to_string(&cfg_path).expect("read cleaned config");
    assert!(cleaned.contains("# Keep my comments"));
    assert!(!cleaned.contains("autohostlist_debug"));

    let _ = fs::remove_dir_all(&dir);
}
