//! Unit and contract tests for `config/hints.toml`, `HintCatalog` overrides, and `{key:...}` placeholders.

#![cfg(feature = "tui")]

/// Temporary filesystem directory helper for testing `~/.config/zapret-rs/hints.toml` overrides.
use std::fs;
/// Monotonic counter keeping temporary override directories isolated across parallel tests.
use std::sync::atomic::{AtomicU64, Ordering};
/// Monotonic timer offsets testing dwell activation and dismissal transitions deterministically.
use std::time::{Duration, Instant};

/// Synthetic keyboard and mouse events driving `AppState` hint interactions in integration tests.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
/// Headless terminal buffer verifying rendered hint overlay text and clickable footer chips.
use ratatui::{Terminal, backend::TestBackend, layout::Rect};

/// TUI config parser/saver helpers verified alongside `[hints]` persistence tests.
use zapret_rs::tui::config::app_config::parse_app_config_str;
use zapret_rs::tui::config::save::{
    PersistentPrefs, render_sparse_app_config_with_prefs, save_hints_prefs_only,
    save_settings_surgically_with_prefs,
};
/// Contextual hint catalog, runtime visibility state, keybind lookup, renderer, and mouse helpers.
use zapret_rs::tui::{
    AppAction, AppState, DEFAULT_HINTS_TOML, HintCatalog, HintId, HintState, HintsMode, HintsPrefs, Keybinds,
    Theme, active_hint_id, draw_app,
    finder::specs::FINDER_FIELD_SPECS,
    hints::context::{FINDER_FIELD_HINTS, SETTING_ROW_HINTS},
    mouse::core::handle_mouse_event,
    resolve_key_placeholders,
    status::check::collect_component_statuses,
};

/// Generates a unique temporary directory under `$TMPDIR` for test isolation.
fn unique_temp_dir(prefix: &str) -> std::path::PathBuf
{
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Builds an isolated [`AppState`] with a temp `config.toml` and `hostlist_auto` profile.
fn isolated_hint_state() -> AppState
{
    let dir = unique_temp_dir("zapret_hints_state");
    let cfg_path = dir.join("config.toml");
    let nfq_path = dir.join("nfqws2.toml");
    fs::write(
        &nfq_path,
        "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nfilter_tcp = [\"443\"]\nhostlist_auto = \"autohostlist.txt\"\n",
    )
    .expect("write isolated nfqws2.toml");
    let body = "nfqws2_config = \"./nfqws2.toml\"\n";
    fs::write(&cfg_path, body).expect("write isolated config.toml");
    let (resolved, _) = parse_app_config_str(body, cfg_path, Some(&dir)).expect("parse isolated config.toml");
    AppState::from_startup_config(resolved, None)
}

/// Ensures every [`HintId`] maps 1:1 to a non-empty entry in compiled `config/hints.toml`.
#[test]
fn embedded_hints_cover_all_ids_with_non_empty_copy()
{
    let mut strict = HintCatalog::embedded();
    strict
        .merge_toml_str(DEFAULT_HINTS_TOML)
        .expect("compiled config/hints.toml should parse cleanly");

    for &id in HintId::ALL
    {
        assert_eq!(HintId::from_key(id.key()), Some(id), "key roundtrip failed for {id:?}");
        let entry = strict
            .get(id)
            .unwrap_or_else(|| panic!("missing entry for hint id `{}` in config/hints.toml", id.key()));
        assert!(
            !entry
                .title
                .trim()
                .is_empty(),
            "empty title for hint `{}`",
            id.key()
        );
        assert!(
            !entry
                .body
                .trim()
                .is_empty(),
            "empty body for hint `{}`",
            id.key()
        );
    }
}

/// Ensures every `{key:...}` token in `config/hints.toml` points to a valid `Keybinds` field.
#[test]
fn embedded_hints_reference_only_valid_keybind_placeholders()
{
    let kb = Keybinds::default();
    let catalog = HintCatalog::embedded();

    for &id in HintId::ALL
    {
        let entry = catalog
            .get(id)
            .expect("hint entry present");
        let mut rest = entry
            .body
            .as_str();
        while let Some(start) = rest.find("{key:")
        {
            let tail = &rest[start + 5..];
            let end = tail
                .find('}')
                .unwrap_or_else(|| panic!("unclosed placeholder in hint `{}`", id.key()));
            let key_id = tail[..end].trim();
            assert!(
                kb.lookup(key_id)
                    .is_some(),
                "hint `{}` references unknown keybind `{key_id}`",
                id.key()
            );
            rest = &tail[end + 1..];
        }
    }
}

/// Verifies partial user overrides replace only specified fields while preserving defaults elsewhere.
#[test]
fn user_override_file_overlays_partial_fields_cleanly()
{
    let dir = unique_temp_dir("zapret_hints_ok");
    let path = dir.join("hints.toml");
    fs::write(
        &path,
        "[finder.domains]\nbody = \"Custom test domains copy\"\n\n[settings.theme]\ntitle = \"Palette\"\n",
    )
    .expect("write test hints.toml");

    let (catalog, warning) = HintCatalog::load_with_override(Some(&path));
    assert!(warning.is_none(), "unexpected warning: {warning:?}");

    let domains = catalog
        .get(HintId::FinderDomains)
        .expect("finder.domains present");
    assert_eq!(domains.title, "Target Domains");
    assert_eq!(domains.body, "Custom test domains copy");

    let theme = catalog
        .get(HintId::SettingsTheme)
        .expect("settings.theme present");
    assert_eq!(theme.title, "Palette");
    assert!(
        theme
            .body
            .contains("{key:settings.rebind}")
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies malformed or unknown-key user override files fall back to defaults with a warning.
#[test]
fn invalid_user_override_falls_back_with_warning()
{
    let dir = unique_temp_dir("zapret_hints_bad");
    let path = dir.join("hints.toml");
    fs::write(&path, "[unknown.section]\ntitle = \"Oops\"\n").expect("write invalid hints.toml");

    let (catalog, warning) = HintCatalog::load_with_override(Some(&path));
    assert!(warning.is_some(), "expected warning for unknown hint key");
    let embedded = HintCatalog::embedded();
    assert_eq!(catalog.get(HintId::FinderDomains), embedded.get(HintId::FinderDomains));

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies `{key:section.field}` expands live remapped keys cleanly and borrows unchanged text.
#[test]
fn key_placeholder_interpolation_uses_active_keybinds()
{
    let unchanged = resolve_key_placeholders("Plain descriptive copy", &Keybinds::default());
    assert!(matches!(unchanged, std::borrow::Cow::Borrowed(_)));

    let kb: Keybinds = toml::from_str("[finder]\nsave_toml = \"Ctrl+s\"\n").expect("parse Keybinds");

    let rendered =
        resolve_key_placeholders("Save via {key:finder.save_toml}; keep {key:missing.action}", &kb);
    assert_eq!(rendered.as_ref(), "Save via Ctrl+s; keep {key:missing.action}");
}

/// Verifies `[hints]` TOML deserializes strictly and saves sparsely without clobbering existing sections.
#[test]
fn hints_prefs_parse_strictly_and_save_surgically()
{
    let dir = unique_temp_dir("zapret_hints_cfg");
    let cfg_path = dir.join("config.toml");
    fs::write(&cfg_path, "# Keep custom header\nno_nft = true\n\n[finder]\nlevel = \"force\"\n")
        .expect("write initial config.toml");

    let mut hints = HintsPrefs::default();
    let default_rendered = render_sparse_app_config_with_prefs(
        zapret_rs::tui::AppRootOptions::default(),
        PersistentPrefs { finder: None, hints: Some(&hints), autohostlist_debug: None },
        None,
        None,
        &Keybinds::default(),
    )
    .expect("render default sparse config");
    assert!(!default_rendered.contains("[hints]"), "default [hints] should be omitted");

    hints.mode = HintsMode::Manual;
    hints.dismiss_forever(HintId::FinderDomains);
    save_settings_surgically_with_prefs(
        &cfg_path,
        zapret_rs::tui::AppRootOptions { no_nft: true, ..Default::default() },
        PersistentPrefs { finder: None, hints: Some(&hints), autohostlist_debug: None },
        Theme::neon(),
        &Keybinds::default(),
    )
    .expect("surgical save with hints");

    let saved = fs::read_to_string(&cfg_path).expect("read updated config.toml");
    assert!(saved.contains("# Keep custom header"));
    assert!(saved.contains("[finder]"));
    assert!(saved.contains("[hints]"));
    assert!(saved.contains("mode = \"manual\""));
    assert!(saved.contains("finder.domains"));

    let (parsed, _) = parse_app_config_str(&saved, cfg_path.clone(), Some(dir.as_path())).expect("reparse");
    assert_eq!(
        parsed
            .hints
            .mode,
        HintsMode::Manual
    );
    assert!(
        parsed
            .hints
            .is_dismissed(HintId::FinderDomains)
    );

    let bad = "[hints]\nunknown_key = true\n";
    assert!(parse_app_config_str(bad, cfg_path.clone(), None).is_err());

    hints.reset_dismissed();
    hints.mode = HintsMode::Auto;
    save_hints_prefs_only(&cfg_path, &hints).expect("clear [hints] when restored to defaults");
    let after_reset = fs::read_to_string(&cfg_path).expect("read config after hints reset");
    assert!(!after_reset.contains("[hints]"));
    assert!(after_reset.contains("[finder]"));

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies `HintState` opens after dwell and session mute blocks automatic dwell reopening.
#[test]
fn hint_state_dwell_and_session_mute_transitions()
{
    let mut state = HintState::default();
    let t0 = Instant::now();
    state.reset_dwell(Some(HintId::FinderDomains), t0);

    state.poll(Some(HintId::FinderDomains), false, t0 + Duration::from_millis(900));
    assert!(!state.visible);

    state.poll(Some(HintId::FinderDomains), false, t0 + Duration::from_millis(1050));
    assert!(state.visible && !state.manual_open);

    state.dismiss_for_session();
    assert!(!state.visible && state.session_muted);
    state.reset_dwell(Some(HintId::FinderProtoHttp), t0 + Duration::from_secs(2));
    state.poll(Some(HintId::FinderProtoHttp), false, t0 + Duration::from_secs(5));
    assert!(!state.visible, "session mute suppresses automatic dwell popups");
}

/// Verifies permanent opt-out suppresses dwell while explicit toggle restores session hints and peeks.
#[test]
fn hint_state_permanent_dismiss_and_manual_toggle_transitions()
{
    let mut state = HintState::default();
    let t0 = Instant::now();
    state.dismiss_for_session();
    assert!(state.toggle(Some(HintId::FinderProtoHttp), t0 + Duration::from_secs(1)));
    assert!(state.visible && !state.session_muted);

    assert_eq!(state.dismiss_current_forever(), Some(HintId::FinderProtoHttp));
    assert!(
        state
            .prefs
            .is_dismissed(HintId::FinderProtoHttp)
    );
    state.reset_dwell(Some(HintId::FinderProtoHttp), t0 + Duration::from_secs(2));
    state.poll(Some(HintId::FinderProtoHttp), false, t0 + Duration::from_secs(5));
    assert!(!state.visible, "permanently dismissed field stays hidden on dwell");

    assert!(state.toggle(Some(HintId::FinderProtoHttp), t0 + Duration::from_secs(6)));
    assert!(!state.toggle(Some(HintId::FinderProtoHttp), t0 + Duration::from_secs(7)));
    assert!(!state.visible);
}

/// Verifies `F1` toggles the focused field hint and `Esc` mutes automatic popups for the session.
#[test]
fn app_state_hint_hotkeys_toggle_and_mute_session()
{
    let mut state = isolated_hint_state();
    assert!(
        !state
            .hints
            .visible
    );

    assert_eq!(state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE)), AppAction::None);
    assert!(
        state
            .hints
            .visible
            && state
                .hints
                .target
                == Some(HintId::FinderDomains)
    );

    assert_eq!(state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)), AppAction::None);
    assert!(
        !state
            .hints
            .visible
            && state
                .hints
                .session_muted
    );
    assert!(
        state
            .status_banner
            .contains("F1")
    );

    assert_eq!(state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE)), AppAction::None);
    assert!(
        state
            .hints
            .visible
            && !state
                .hints
                .session_muted
    );
}

/// Verifies `D` persists permanent hint opt-out and inline text editing suppresses active popups.
#[test]
fn app_state_hint_hotkeys_persist_dismiss_and_respect_editing()
{
    let mut state = isolated_hint_state();
    assert_eq!(state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE)), AppAction::None);
    assert_eq!(
        state.handle_key(KeyEvent::new(KeyCode::Char('D'), KeyModifiers::SHIFT)),
        AppAction::SaveHintsPrefs
    );
    assert!(
        !state
            .hints
            .visible
    );
    assert!(
        state
            .hints
            .prefs
            .is_dismissed(HintId::FinderDomains)
    );

    state
        .finder
        .editing_text = true;
    state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    assert!(
        !state
            .hints
            .visible,
        "inline text editing suppresses hints"
    );
}

/// Renders `state` into a `TestBackend` grid of `(width, height)` and returns per-row strings.
fn render_rows(state: &AppState, width: u16, height: u16) -> Vec<String>
{
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|f| draw_app(f, state))
        .expect("draw frame");
    let buf = terminal
        .backend()
        .buffer();
    (0..height)
        .map(|y| {
            (0..width)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
        })
        .collect()
}

/// Locates column/row `(x, y)` of the first cell matching `needle` in rendered rows.
fn find_text_coords(rows: &[String], needle: &str) -> Option<(u16, u16)>
{
    rows.iter()
        .enumerate()
        .find_map(|(y, row)| {
            let byte_idx = row.find(needle)?;
            let char_col = row[..byte_idx]
                .chars()
                .count();
            Some((u16::try_from(char_col).ok()?, u16::try_from(y).ok()?))
        })
}

/// Dispatches a left mouse click at `(x, y)` inside `(width, height)`.
fn click_at(state: &mut AppState, x: u16, y: u16, width: u16, height: u16) -> AppAction
{
    handle_mouse_event(
        state,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        },
        Rect::new(0, 0, width, height),
    )
}

/// Clicks rendered footer chip `label` at `120x32` and returns the resulting [`AppAction`].
fn click_footer_chip(state: &mut AppState, label: &str) -> AppAction
{
    let rows = render_rows(state, 120, 32);
    let (x, y) = find_text_coords(&rows, label).unwrap_or_else(|| panic!("missing footer chip `{label}`"));
    click_at(state, x, y, 120, 32)
}

/// Verifies `draw_hint_popup` renders status preflight notes and handles clicking `[Esc] Hide`.
#[test]
fn rendered_hint_popup_renders_status_note_and_handles_hide_click()
{
    let mut state = isolated_hint_state();
    state
        .finder
        .focus_idx = 8; // NoNft includes live privilege note
    state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    let screen = render_rows(&state, 120, 32).join("\n");
    assert!(
        screen.contains("? Manual Packet Filter")
            && screen.contains("Status:")
            && screen.contains("[Esc] Hide")
            && screen.contains("[D] Never")
            && screen.contains("[Mute All]")
    );

    assert_eq!(click_footer_chip(&mut state, "[Esc] Hide"), AppAction::None);
    assert!(
        !state
            .hints
            .visible
            && state
                .hints
                .session_muted
    );
}

/// Verifies clicking `[D] Never` and `[Mute All]` triggers permanent opt-out persistence.
#[test]
fn rendered_hint_popup_handles_never_and_mute_all_mouse_clicks()
{
    let mut state = isolated_hint_state();
    state
        .finder
        .focus_idx = 8;
    state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    assert_eq!(click_footer_chip(&mut state, "[D] Never"), AppAction::SaveHintsPrefs);
    assert!(
        !state
            .hints
            .visible
            && state
                .hints
                .prefs
                .is_dismissed(HintId::FinderNoNft)
    );

    state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    assert_eq!(click_footer_chip(&mut state, "[Mute All]"), AppAction::SaveHintsPrefs);
    assert!(
        state
            .hints
            .prefs
            .mode
            == HintsMode::Off
            && !state
                .hints
                .visible
    );
}

/// Verifies hint popup renders within narrow viewports without panicking or overflowing bounds.
#[test]
fn narrow_viewport_hint_popup_clamps_cleanly()
{
    let mut state = isolated_hint_state();
    state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    let rows = render_rows(&state, 52, 16);
    assert!(
        rows.join("\n")
            .contains("Target Domains")
    );
}

/// Verifies contextual hints resolve and render across Tabs 2, 3, 4, 5, and 6, while filter edits suppress them.
#[test]
fn multi_tab_hint_targets_resolve_and_respect_inline_filter_suppression()
{
    let mut state = isolated_hint_state();
    let cases = [
        ('2', Some(HintId::RunInspector), "? Packet Inspector"),
        ('3', Some(HintId::ConfigToml), "? nfqws2.toml Preview"),
        ('4', Some(HintId::SpeedSummary), "? Before / After Speed Check"),
        ('6', Some(HintId::HostlistAuto), "? Auto Hostlist"),
    ];
    for (tab_key, expected_id, expected_title) in cases
    {
        state.handle_key(KeyEvent::new(KeyCode::Char(tab_key), KeyModifiers::NONE));
        assert_eq!(active_hint_id(&state), expected_id);
        state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
        assert!(
            state
                .hints
                .visible
        );
        let screen = render_rows(&state, 120, 32).join("\n");
        assert!(screen.contains(expected_title), "missing `{expected_title}` for tab `{tab_key}`");
    }

    // Tab 6 inline `/` filter suppresses contextual hints until dismissed.
    state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    assert!(
        state
            .hostlist
            .filter_editing
    );
    state.poll_hint(std::time::Instant::now());
    assert!(
        !state
            .hints
            .visible
    );
    state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

    // Tab 5 Status collects component rows and maps each selected row dynamically.
    state.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE));
    assert!(
        !state
            .status
            .checks
            .is_empty()
    );
    let first_id = active_hint_id(&state).expect("status first check hint");
    state.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_ne!(active_hint_id(&state), Some(first_id));
    state.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    assert!(
        state
            .hints
            .visible
    );

    state.set_active_toml(String::new());
    state.handle_key(KeyEvent::new(KeyCode::Char('6'), KeyModifiers::NONE));
    assert_eq!(active_hint_id(&state), Some(HintId::HostlistUnconfigured));
}

/// Verifies the `[?] Keys` help modal renders updated `toggle_hint` and `dismiss_hint_forever` bindings.
#[test]
fn help_modal_displays_hint_toggle_and_dismiss_keybinds()
{
    let mut state = isolated_hint_state();
    state.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert!(state.help_open);
    let screen = render_rows(&state, 120, 32).join("\n");
    assert!(screen.contains("[F1] Hints"));
    assert!(screen.contains("[D] Dismiss Active Hint"));
}

/// Ensures `FINDER_FIELD_SPECS`, `hints_context` slices, and Tab 5 `ComponentCheck::hint` entries remain aligned.
#[test]
fn hint_id_slice_ranges_remain_aligned()
{
    assert_eq!(FINDER_FIELD_SPECS.len(), zapret_rs::tui::FinderField::ALL.len());
    assert_eq!(FINDER_FIELD_HINTS.len(), zapret_rs::tui::FinderField::ALL.len());
    for (idx, (&field, spec)) in zapret_rs::tui::FinderField::ALL
        .iter()
        .zip(FINDER_FIELD_SPECS.iter())
        .enumerate()
    {
        assert_eq!(spec.field, field, "FinderField spec mismatch at index {idx}");
        assert_eq!(spec.hint, FINDER_FIELD_HINTS[idx], "Finder hint mismatch at index {idx}");
    }
    let mut state = isolated_hint_state();
    state
        .status
        .refresh_pending = true;
    let checks = collect_component_statuses(&state);
    let actual: Vec<(&str, HintId)> = checks
        .iter()
        .map(|c| (c.name, c.hint))
        .collect();
    assert_eq!(
        actual,
        vec![
            ("Privileges", HintId::StatusPrivileges),
            ("Packet Driver", HintId::StatusDriver),
            ("Lua Scripts", HintId::StatusLua),
            ("Probe (curl)", HintId::StatusProbe),
            ("DNS Resolver", HintId::StatusDns),
            ("Config", HintId::StatusConfig),
            ("Daemon & IPC", HintId::StatusDaemonIpc),
            ("Web UI", HintId::StatusWebUi),
            ("Strategy Scan", HintId::StatusStrategyScan),
            ("Speed Test", HintId::StatusSpeedTest),
            ("Active Network", HintId::StatusNetwork),
        ]
    );
    assert_eq!(SETTING_ROW_HINTS[0], HintId::SettingsTheme);
    assert_eq!(SETTING_ROW_HINTS[6], HintId::SettingsResetHints);
}
