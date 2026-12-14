//! Mutable `zapret-rs` TUI application state and pure keyboard/event state transitions.

/// Interior-mutable scroll bound cache for the `?` keybindings popup.
use std::cell::Cell;
/// Bounded ring buffers for live scan and daemon log panels.
use std::collections::VecDeque;
/// Path handling for config files, Lua directories, control sockets, and executable paths.
use std::path::PathBuf;

/// Keyboard event primitives handled by [`AppState::handle_key`].
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Interactive path expansion and persistent daemon override model from `config.toml`.
use crate::tools::{DaemonAppOverrides, expand_tilde};
/// Centralized TUI `config.toml` defaults, root options, persistent Finder preferences, and startup resolution types.
use crate::tui::app_config::{AppRootOptions, FinderPrefs, ResolvedAppConfig, default_app_config_path};
/// Sparse surgical persistence helper writing `[finder]` updates into `config.toml`.
use crate::tui::app_config_save::save_finder_prefs_only;
/// Application clipboard shortcut detector mapping `Ctrl+v` / `Ctrl+y` cleanly before mode dispatch.
use crate::tui::clipboard_context::has_paste_target;
/// Compiled and user-overridden contextual hint copy catalog.
use crate::tui::hints::HintCatalog;
/// Runtime contextual hint state and `[hints]` preferences from `config.toml`.
use crate::tui::hints_state::{HintState, HintsPrefs};
/// Tab 6 interactive Auto Hostlist and Blacklist manager state.
use crate::tui::hostlist_tab::HostlistTabState;
/// Live packet inspector state for Tab 2.
use crate::tui::inspect::PacketInspectorState;
/// Remappable TUI keybinding map (`[keybinds.*]` in `config.toml`).
use crate::tui::keybind_schema::Keybinds;
/// Floating capability-grant, `sudo` auth, and daemon-stop confirmation modal state.
use crate::tui::modal::{AuthModal, ModalKeyResult, ModalPurpose};
/// Centered plain-text domain/web prompt modal state.
use crate::tui::prompt_modal::{PromptKeyResult, PromptModal};
/// Tab 7 interactive `config.toml`, theme, and keybinding manager state.
use crate::tui::settings_tab::SettingsTabState;
/// Before/after speed comparison state for Tab 4.
use crate::tui::speed::SpeedState;
/// Tab 1, Tab 2, Tab 3, and Tab 5 state sub-structs extracted from [`AppState`].
use crate::tui::tab_states::{ConfigTabState, FinderState, RunState, StatusTabState};
/// Configurable color theme palette.
use crate::tui::theme_config::Theme;
/// Shared TUI enums and worker event types.
use crate::tui::types::{
    ActiveTab, AppAction, FinderField, PanelFocusState, PostCapsAction, step_u16_scroll,
};

/// Maximum number of log lines retained in each scrollable log panel.
const MAX_LOG_LINES: usize = 200;

/// Top-level TUI application container combining UI chrome with per-tab domain sub-states.
pub struct AppState
{
    /// Currently visible top-level tab.
    pub tab: ActiveTab,
    /// Transient footer notification line.
    pub status_banner: String,
    /// Active floating capability-grant / `sudo` / stop-confirm modal, when visible.
    pub modal: Option<AuthModal>,
    /// `true` while the centered `?` keybindings popup is open.
    pub help_open: bool,
    /// Vertical line scroll offset inside the centered `?` keybindings popup.
    pub help_scroll: u16,
    /// Cached maximum vertical scroll offset for the `?` keybindings popup from the last draw.
    pub(crate) help_max_scroll: Cell<u16>,
    /// Action automatically resumed once capability grant triggers a seamless restart.
    pub pending_caps_action: Option<PostCapsAction>,
    /// Per-tab focused panel and scroll offsets switched via `Tab` / `Shift+Tab`.
    pub focus: PanelFocusState,
    /// Active configurable TUI color palette (`neon` by default, or from `config.toml` / `theme.toml`).
    pub theme: Theme,
    /// Active configurable keymap (`Keybinds::default()` by default, or from `config.toml`).
    pub keybinds: Keybinds,
    /// Resolved centralized `config.toml` path written on `save_config`.
    pub app_config_path: PathBuf,
    /// Tab 1 (`Strategy Finder`) form inputs, scan configuration, progress, results, and log state.
    pub finder: FinderState,
    /// Tab 2 daemon session status, counters, socket override, and logs.
    pub run: RunState,
    /// Tab 3 active TOML, profile summary, pending merge, and domain lists.
    pub config: ConfigTabState,
    /// Live packet inspector table, filter, pause toggle, and detail popup state on Tab 2.
    pub inspector: PacketInspectorState,
    /// Before/after speed comparison results and phase on Tab 4.
    pub speed: SpeedState,
    /// Active centered plain-text input modal (Blacklist / Auto Hostlist / Web UI).
    pub prompt_modal: Option<PromptModal>,
    /// Active in-TUI Web UI `(url, pairing_passcode)` when running; `None` when stopped.
    pub web_status: Option<(String, String)>,
    /// Tab 5 operational diagnostics table, DNS preset, and process privilege state.
    pub status: StatusTabState,
    /// Tab 6 interactive Auto Hostlist and Blacklist selection and filter state.
    pub hostlist: HostlistTabState,
    /// Tab 7 interactive `config.toml` settings, theme, and live keybinding manager state.
    pub settings: SettingsTabState,
    /// Shared TUI-wide contextual hint visibility, dwell clock, and catalog state.
    pub hints: HintState,
    /// When `true`, terminal mouse click and scroll-wheel capture is enabled.
    pub mouse_capture: bool,
    /// Persistent `config.toml` daemon overrides forwarded into `nfqws2` launches.
    pub daemon_overrides: DaemonAppOverrides,
}

impl AppState
{
    /// Initializes TUI state with auto-detected Lua directory, capability snapshot, and optional config.
    pub fn new(initial_config: Option<PathBuf>, initial_lua_dir: Option<PathBuf>, no_nft: bool) -> Self
    {
        let resolved = ResolvedAppConfig {
            app_config_path: default_app_config_path(),
            nfqws2_config: initial_config,
            lua_dir: initial_lua_dir,
            no_nft,
            mouse: true,
            control_socket: None,
            daemon_overrides: DaemonAppOverrides::default(),
            finder: FinderPrefs::default(),
            hints: HintsPrefs::default(),
            theme: Theme::neon(),
            keybinds: Keybinds::default(),
        };
        Self::from_startup_config(resolved, None)
    }

    /// Builds TUI state from pre-resolved centralized `config.toml`, CLI overrides, and warnings.
    pub fn from_startup_config(resolved: ResolvedAppConfig, warning: Option<String>) -> Self
    {
        let hints_override = resolved
            .hints
            .resolved_override_path(
                resolved
                    .app_config_path
                    .parent(),
            );
        let (catalog, hints_warning) = HintCatalog::load_with_override(Some(&hints_override));
        let finder = FinderState::from_startup(
            resolved.nfqws2_config,
            resolved.lua_dir,
            resolved.no_nft,
            resolved.finder,
        );
        let help_key = resolved
            .keybinds
            .global
            .help
            .primary_label();

        let mut state = Self {
            tab: ActiveTab::Finder,
            status_banner: format!("Ready. Press '{help_key}' for keybindings."),
            modal: None,
            help_open: false,
            help_scroll: 0,
            help_max_scroll: Cell::new(0),
            pending_caps_action: None,
            focus: PanelFocusState::default(),
            theme: resolved.theme,
            keybinds: resolved.keybinds,
            app_config_path: resolved.app_config_path,
            finder,
            run: RunState::default(),
            config: ConfigTabState::default(),
            inspector: PacketInspectorState::default(),
            speed: SpeedState::default(),
            prompt_modal: None,
            web_status: None,
            status: StatusTabState::default(),
            hostlist: HostlistTabState::default(),
            settings: SettingsTabState::default(),
            hints: HintState::from_startup(resolved.hints, catalog),
            mouse_capture: resolved.mouse,
            daemon_overrides: resolved.daemon_overrides,
        };
        state
            .run
            .control_socket_override = resolved.control_socket;
        let cfg_path = expand_tilde(
            &state
                .finder
                .output_path,
        );
        if let Ok(text) = std::fs::read_to_string(&cfg_path)
        {
            state.set_active_toml(text);
            state.status_banner = format!("Loaded {}", cfg_path.display());
        }
        if let Some(warn) = warning.or(hints_warning)
        {
            state.status_banner = warn;
        }
        state
    }

    /// Extracts persistent Tab 1 scan preferences into a [`FinderPrefs`] snapshot.
    pub fn finder_prefs(&self) -> FinderPrefs
    {
        self.finder
            .to_prefs()
    }

    /// Borrows active scalar `config.toml` preamble options from current form and run state.
    pub fn root_options(&self) -> AppRootOptions<'_>
    {
        AppRootOptions {
            nfqws2_config: Some(
                self.finder
                    .output_path
                    .as_str(),
            ),
            lua_dir: Some(
                self.finder
                    .lua_dir_input
                    .as_str(),
            ),
            no_nft: self
                .finder
                .no_nft,
            control_socket: self
                .run
                .control_socket_override
                .as_deref(),
        }
    }

    /// Applies persisted [`FinderPrefs`] onto the active Tab 1 form state.
    pub fn apply_finder_prefs(&mut self, prefs: FinderPrefs)
    {
        self.finder
            .apply_prefs(prefs);
    }

    /// Persists active Tab 1 scan preferences surgically into `self.app_config_path`.
    pub(crate) fn save_finder_prefs(&self)
    {
        let _ = save_finder_prefs_only(&self.app_config_path, &self.finder_prefs());
    }

    /// Returns the currently focused [`FinderField`].
    pub fn focused_field(&self) -> FinderField
    {
        FinderField::ALL[self
            .finder
            .focus_idx
            .min(FinderField::ALL.len() - 1)]
    }

    /// Pushes `msg` into a bounded [`VecDeque`], evicting the oldest line once full.
    fn push_bounded_log(buf: &mut VecDeque<String>, msg: String)
    {
        if buf.len() >= MAX_LOG_LINES
        {
            buf.pop_front();
        }
        buf.push_back(msg);
    }

    /// Appends a bounded line to the Finder log buffer.
    pub fn push_finder_log(&mut self, msg: impl Into<String>)
    {
        Self::push_bounded_log(
            &mut self
                .finder
                .logs,
            msg.into(),
        );
    }

    /// Appends a bounded line to the Run daemon log buffer.
    pub fn push_run_log(&mut self, msg: impl Into<String>)
    {
        Self::push_bounded_log(&mut self.run.logs, msg.into());
    }

    /// Opens the centered floating modal for granting `CAP_NET_ADMIN|CAP_NET_RAW`.
    pub fn open_caps_modal(&mut self)
    {
        self.open_caps_modal_for(None);
    }

    /// Opens the capability-grant modal and remembers any `action` to resume after restart.
    pub fn open_caps_modal_for(&mut self, action: Option<PostCapsAction>)
    {
        self.pending_caps_action = action;
        self.modal = Some(
            if cfg!(windows)
            {
                AuthModal::confirm(
                    ModalPurpose::GrantCaps,
                    "UAC \"runas\" -> elevated zapret-rs.exe (or install --task)".to_owned(),
                )
            }
            else
            {
                AuthModal::open(
                    ModalPurpose::GrantCaps,
                    format!(
                        "sudo setcap cap_net_admin,cap_net_raw+ep {}",
                        self.status
                            .exe_path
                    ),
                )
            },
        );
    }

    /// Handles universal `Ctrl+v` paste and `Ctrl+y` selection copy shortcuts across all overlays and tabs.
    fn handle_clipboard_shortcut(&self, key: KeyEvent) -> Option<AppAction>
    {
        if !key
            .modifiers
            .contains(KeyModifiers::CONTROL)
        {
            return None;
        }
        match key.code
        {
            KeyCode::Char('v' | 'V') if has_paste_target(self) => Some(AppAction::PasteClipboard),
            KeyCode::Char('y' | 'Y') => Some(AppAction::CopyContextText),
            _ => None,
        }
    }

    /// Steps `help_scroll` by signed `delta`, clamped when `help_max_scroll` was rendered.
    pub(crate) fn step_help_scroll(&mut self, delta: isize)
    {
        step_u16_scroll(
            &mut self.help_scroll,
            self.help_max_scroll
                .get(),
            delta,
        );
    }

    /// Handles navigation scroll and dismissal keys while the `?` keybinds popup is open.
    fn handle_help_modal_key(&mut self, key: KeyEvent) -> AppAction
    {
        if let Some(delta) = self
            .keybinds
            .nav
            .vertical_delta(key, 5)
        {
            self.step_help_scroll(delta);
            return AppAction::None;
        }
        if matches!(key.code, KeyCode::Esc | KeyCode::Enter)
            || self
                .keybinds
                .global
                .help
                .contains(key)
            || self
                .keybinds
                .global
                .quit
                .contains(key)
        {
            self.help_open = false;
            self.help_scroll = 0;
            self.reset_hint();
        }
        AppAction::None
    }

    /// Processes a terminal key press and returns any side-effect [`AppAction`] for the runner.
    pub fn handle_key(&mut self, key: KeyEvent) -> AppAction
    {
        if self
            .settings
            .capturing_rebind
        {
            return self.handle_settings_key(key);
        }
        if let Some(clip_act) = self.handle_clipboard_shortcut(key)
        {
            return clip_act;
        }
        if let Some(modal) = self
            .modal
            .as_mut()
        {
            let purpose = modal.purpose;
            return match modal.handle_key(key)
            {
                ModalKeyResult::KeepOpen => AppAction::None,
                ModalKeyResult::Close =>
                {
                    self.modal = None;
                    self.pending_caps_action = None;
                    if purpose == ModalPurpose::ConfirmMergeConfig
                    {
                        self.config
                            .pending_merge = None;
                        self.status_banner = "Kept new scan config only (press 's' to save).".to_owned();
                    }
                    self.reset_hint();
                    AppAction::None
                }
                ModalKeyResult::Submit if purpose == ModalPurpose::ConfirmSpeedTest =>
                {
                    self.modal = None;
                    AppAction::RunSpeedTest
                }
                ModalKeyResult::Submit => AppAction::SubmitModal,
                ModalKeyResult::MoveOption(delta) =>
                {
                    self.step_host_modal_option(purpose, delta);
                    AppAction::None
                }
                ModalKeyResult::ToggleOption =>
                {
                    self.toggle_host_modal_option(purpose, None);
                    AppAction::None
                }
                ModalKeyResult::KeepExisting =>
                {
                    self.modal = None;
                    if let Some((prev, _)) = self
                        .config
                        .pending_merge
                        .take()
                    {
                        self.set_active_toml(prev);
                    }
                    self.status_banner = "Kept existing config (discarded new scan).".to_owned();
                    self.reset_hint();
                    AppAction::None
                }
            };
        }
        if let Some(prompt) = self
            .prompt_modal
            .as_mut()
        {
            return match prompt.handle_key(key)
            {
                PromptKeyResult::KeepOpen => AppAction::None,
                PromptKeyResult::Close =>
                {
                    self.prompt_modal = None;
                    AppAction::None
                }
                PromptKeyResult::Submit => AppAction::SubmitPrompt,
            };
        }
        if key
            .modifiers
            .contains(KeyModifiers::CONTROL)
            && key.code == KeyCode::Char('c')
        {
            return AppAction::Quit;
        }
        if self.help_open
        {
            return self.handle_help_modal_key(key);
        }
        if self
            .finder
            .editing_text
        {
            return self.handle_text_edit_key(key);
        }
        if self
            .inspector
            .filter_editing
        {
            return self.handle_run_key(key);
        }
        if self
            .hostlist
            .filter_editing
        {
            return self.handle_hostlist_key(key);
        }
        if self
            .settings
            .capturing_rebind
            || self
                .settings
                .editing_option
        {
            return self.handle_settings_key(key);
        }
        if let Some(hint_act) = self.handle_active_hint_popup_key(key)
        {
            return hint_act;
        }
        if let Some(action) = self.handle_global_key(key)
        {
            return action;
        }
        match self.tab
        {
            ActiveTab::Finder => self.handle_finder_key(key),
            ActiveTab::Run => self.handle_run_key(key),
            ActiveTab::Config => self.handle_config_key(key),
            ActiveTab::Speed => self.handle_speed_key(key),
            ActiveTab::Status => self.handle_status_key(key),
            ActiveTab::Hostlist => self.handle_hostlist_key(key),
            ActiveTab::Settings => self.handle_settings_key(key),
        }
    }
}
