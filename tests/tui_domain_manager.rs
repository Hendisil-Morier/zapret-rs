//! Offline TUI tests for mode-adaptive Tab 6 Domain Manager (`Scanned Only` profile picker & `Catch-All`).

use std::fs;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{Terminal, backend::TestBackend, layout::Rect};

use zapret_rs::config::AppConfig;
use zapret_rs::tui::hostlist::state::{delete_selected_hostlist_offline, move_selected_hostlist_offline};
use zapret_rs::tui::mouse::core::handle_mouse_event;
use zapret_rs::tui::web_actions::apply_prompt_offline;
use zapret_rs::tui::{AppAction, AppState, HostlistFocus, PromptKind, draw_app};

fn key(code: KeyCode) -> KeyEvent
{
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn type_str(state: &mut AppState, text: &str)
{
    for ch in text.chars()
    {
        state.handle_key(key(KeyCode::Char(ch)));
    }
}

fn find_rendered_coords(term: &Terminal<TestBackend>, needle: &str) -> Option<(u16, u16)>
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
            return u16::try_from(
                row[..byte_idx]
                    .chars()
                    .count(),
            )
            .ok()
            .map(|x| (x, y));
        }
    }
    None
}

/// Verifies adding `discord.com` to checked `Scanned Only` profiles via keyboard/click and roundtrip moves.
fn verify_scanned_only_add_and_move(
    state: &mut AppState,
    term: &mut Terminal<TestBackend>,
    area: Rect,
    cfg_path: &std::path::Path,
)
{
    state.handle_key(key(KeyCode::Char('a')));
    type_str(state, "Discord.COM");
    state.handle_key(key(KeyCode::Tab));
    state.handle_key(key(KeyCode::Down));
    state.handle_key(key(KeyCode::Char(' ')));
    term.draw(|f| draw_app(f, state))
        .expect("draw targeted prompt");
    let (px, py) = find_rendered_coords(term, "#2 quic:fake").expect("profile row #2");
    for _ in 0..2
    {
        handle_mouse_event(
            state,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: px + 1,
                row: py,
                modifiers: KeyModifiers::NONE,
            },
            area,
        );
    }
    assert_eq!(state.handle_key(key(KeyCode::Enter)), AppAction::SubmitPrompt);
    apply_prompt_offline(state);
    assert!(
        state
            .prompt_modal
            .is_none()
    );

    let parsed = AppConfig::from_toml_file(cfg_path).expect("reload disk toml");
    assert_eq!(
        parsed.profiles[0]
            .lists
            .hostlist_domains,
        vec!["youtube.com", "discord.com"]
    );
    assert_eq!(
        parsed.profiles[1]
            .lists
            .hostlist_domains,
        vec!["twitch.tv", "discord.com"]
    );

    state
        .hostlist
        .auto_sel = 0;
    assert_eq!(state.handle_key(key(KeyCode::Char('x'))), AppAction::MoveHostlistEntry);
    move_selected_hostlist_offline(state);
    assert_eq!(
        state
            .config
            .exclude_entries,
        vec!["discord.com".to_owned()]
    );

    state.handle_key(key(KeyCode::Right));
    assert_eq!(
        state
            .hostlist
            .focus,
        HostlistFocus::Blacklist
    );
    assert_eq!(state.handle_key(key(KeyCode::Char('x'))), AppAction::None);
    assert_eq!(
        state
            .prompt_modal
            .as_ref()
            .map(|m| m.kind),
        Some(PromptKind::AddTargetedDomain)
    );
    assert!(
        state
            .prompt_modal
            .as_ref()
            .is_some_and(|m| m.remove_from_blacklist)
    );
    assert_eq!(state.handle_key(key(KeyCode::Enter)), AppAction::SubmitPrompt);
    apply_prompt_offline(state);
    assert!(
        state
            .config
            .exclude_entries
            .is_empty()
    );
}

#[test]
fn tab6_scanned_only_manager_picks_target_profiles_moves_and_renders()
{
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_tui_scanned_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    let cfg_path = dir.join("nfqws2.toml");
    fs::write(
        &cfg_path,
        "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"tls13:multisplit\"\nfilter_tcp = [\"443\"]\nfilter_l7 = [\"tls\"]\nhostlist_domains = [\"youtube.com\"]\n\n[[profiles]]\nname = \"quic:fake\"\nfilter_udp = [\"443\"]\nfilter_l7 = [\"quic\"]\nhostlist_domains = [\"twitch.tv\"]\n",
    )
    .expect("write cfg");

    let mut state = AppState::new(Some(cfg_path.clone()), None, false);
    state.handle_key(key(KeyCode::Char('6')));

    let area = Rect::new(0, 0, 120, 32);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).expect("term");
    term.draw(|f| draw_app(f, &state))
        .expect("draw scanned");
    let screen: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(screen.contains("Domain Manager [Scanned Only]"));
    assert!(screen.contains("Targeted Domains (2)"));
    assert!(screen.contains("[tls13:multisplit]") && screen.contains("[quic:fake]"));

    // Guard blocks deleting the sole remaining domain of a Scanned Only profile.
    state.handle_key(key(KeyCode::Down));
    assert_eq!(state.handle_key(key(KeyCode::Char('d'))), AppAction::DeleteSelectedDomain);
    delete_selected_hostlist_offline(&mut state);
    assert!(
        state
            .status_banner
            .contains("cannot remove last domain")
    );

    verify_scanned_only_add_and_move(&mut state, &mut term, area, &cfg_path);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tab6_catch_all_mode_renders_full_width_blacklist_and_locks_focus()
{
    let mut state = AppState::new(None, None, false);
    state.set_active_toml(
        "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"catch-all\"\nfilter_l7 = [\"tls\"]\nhostlist_exclude_domains = [\"bank.example.com\"]\n".to_owned(),
    );
    state.handle_key(key(KeyCode::Char('6')));
    assert_eq!(
        state
            .hostlist
            .focus,
        HostlistFocus::Blacklist
    );
    state.handle_key(key(KeyCode::Left));
    state.handle_key(key(KeyCode::Tab));
    assert_eq!(
        state
            .hostlist
            .focus,
        HostlistFocus::Blacklist
    );

    state.handle_key(key(KeyCode::Char('a')));
    assert!(
        state
            .prompt_modal
            .is_none()
    );
    assert!(
        state
            .status_banner
            .contains("Catch-all")
    );

    let area = Rect::new(0, 0, 100, 28);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).expect("term");
    term.draw(|f| draw_app(f, &state))
        .expect("draw catch-all");
    let screen: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(screen.contains("Domain Manager [Catch-All]"));
    assert!(screen.contains("Blacklist (1) [hostlist_exclude]"));
    assert!(!screen.contains("Auto Hostlist ("));
    assert!(!screen.contains("Targeted Domains ("));

    // Clicking on the left half of the body hits the full-width Blacklist pane cleanly.
    let (bx, by) = find_rendered_coords(&term, "bank.example.com").expect("blacklist row");
    assert!(bx < 40);
    handle_mouse_event(
        &mut state,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: bx + 1,
            row: by,
            modifiers: KeyModifiers::NONE,
        },
        area,
    );
    assert_eq!(
        state
            .hostlist
            .focus,
        HostlistFocus::Blacklist
    );
    assert_eq!(
        state
            .hostlist
            .blacklist_sel,
        0
    );
}

#[test]
fn tab6_unconfigured_mode_shows_onboarding_and_blocks_domain_prompts()
{
    let mut state = AppState::new(None, None, false);
    state.set_active_toml(String::new());
    state.handle_key(key(KeyCode::Char('6')));

    let area = Rect::new(0, 0, 100, 28);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).expect("term");
    term.draw(|f| draw_app(f, &state))
        .expect("draw unconfigured");
    let screen: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(screen.contains("Domain Manager [No Config]"));
    assert!(screen.contains("No Active Config"));
    assert!(!screen.contains("press 'b' to blacklist domains from Catch-All"));

    for ch in ['a', 'b', 'd', 'm', 'x']
    {
        assert_eq!(state.handle_key(key(KeyCode::Char(ch))), AppAction::None);
        assert!(
            state
                .prompt_modal
                .is_none()
        );
        assert!(
            state
                .status_banner
                .contains("No [[profiles]] in nfqws2.toml yet")
        );
    }
}
