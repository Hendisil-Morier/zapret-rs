//! Interactive `ratatui` TUI wrapping `strat_finder`, config preview, and live `nfqws2` execution.

/// Side-effectful action executors bridging Tab 1/2/3 workers, `sudo` modals, and remote attach.
pub mod actions;
/// System clipboard I/O and context-aware TUI copy/paste helpers.
pub mod clipboard;
/// Centralized `config.toml` loading, recursive import merging, sparse saving, TOML splicing, and Tab 3 editor/renderer.
pub mod config;
/// Daemon lifecycle orchestration, detached background launch, and systemd integration for Tab 2.
pub mod daemon;
/// Tab 1 Strategy Finder network targeting, specs, state, key handling, and renderers.
pub mod finder;
/// Contextual TUI hint catalog, runtime dwell/visibility state, focus mapping, and popup renderer.
pub mod hints;
/// Tab 6 Auto Hostlist & Blacklist state, side-effectful operations, and renderer.
pub mod hostlist;
/// Host install/uninstall checklist options, elevation actions, and modal renderer.
pub mod install;
/// Keybinding primitive parser, remappable `[keybinds.*]` schema, and `?` help modal renderer.
pub mod keybinds;
/// Floating centered authentication, confirmation, and plain-text prompt modals.
pub mod modals;
/// Mouse click hit-testing, modal handlers, and per-tab wheel/click dispatch.
pub mod mouse;
/// Pure `ratatui` layout and widget renderer for all seven tabs.
pub mod render;
/// Tab 2 (`Run nfqws2`) session lifecycle, remote attach, workers, packet inspector, and renderer.
pub mod run;
/// Terminal session RAII guard, event loop, worker ticking, and seamless re-exec snapshot.
pub mod session;
/// Tab 7 centralized Settings state, option specs, actions, and renderer.
pub mod settings;
/// Tab 4 before/after speed comparison state, background runner, and renderer.
pub mod speed;
/// Mutable TUI application state and pure keyboard/event transitions.
pub mod state;
/// Global hotkeys shared by every tab (help, quit, tab switching, panel focus, themes).
pub mod state_global;
/// Tab 2 (Run), Tab 3 (Config), and Tab 4 (Speed) keyboard handlers for [`AppState`].
pub mod state_tabs;
/// Tab 5 operational component status checks, background probe, debug report, and renderer.
pub mod status;
/// Domain-scoped sub-state structs (`StatusTabState`, etc.) extracted from `AppState`.
pub mod tab_states;
/// Top-level navigation tab enum shared by state, renderer, and key handling.
pub mod tabs;
/// Color theme palette presets, TOML/CLI theme overrides, and shared `ratatui` widget chrome.
pub mod theme;
/// Navigation enums, form field descriptors, telemetry counters, and worker events.
pub mod types;
/// TUI side-effect executors for Blacklist (`hostlist_exclude`), Auto Hostlist, and Web UI actions.
pub mod web_actions;

/// Re-exported shared telemetry counters, verdicts, decoded records, and builder.
pub use crate::telemetry::{PacketCounters, PacketRecord, PacketVerdict, build_packet_record};
/// Re-exported centralized app configuration loader, root options, persistent Finder prefs, and keybind types.
pub use config::{AppRootOptions, FinderPrefs, ResolvedAppConfig};
/// Re-exported Tab 1 active network targeting and circular TOML rendering helpers.
pub use finder::{discover_active_network_label, render_finder_scan_toml, resolve_finder_network_target};
/// Re-exported contextual hint focus mapper helper.
pub use hints::active_hint_id;
/// Re-exported runtime contextual hint visibility state and `[hints]` config schema.
pub use hints::{DEFAULT_HINT_DWELL_MS, HintState, HintsMode, HintsPrefs};
/// Re-exported contextual hint catalog types, identifiers, and keybind placeholder resolver.
pub use hints::{
    DEFAULT_HINTS_TOML, HintCatalog, HintEntry, HintId, default_hints_override_path, resolve_key_placeholders,
};
/// Re-exported Tab 6 interactive Auto Hostlist focus and selection state.
pub use hostlist::{HostlistFocus, HostlistTabState};
/// Re-exported keybinding schema, primitive, list types, and `?` help modal renderer.
pub use keybinds::{KeyBind, KeyList, Keybinds, draw_keybinds_modal};
/// Re-exported floating authentication, confirmation, and plain-text prompt modal overlays.
pub use modals::{
    AuthModal, ModalKeyResult, ModalPurpose, PromptKeyResult, PromptKind, PromptModal, draw_auth_modal,
    draw_prompt_modal,
};
/// Re-exported top-level frame renderer for headless tests and the event loop.
pub use render::draw_app;
/// Re-exported live packet inspector state, verdict filters, widgets, and remote attach helpers.
pub use run::{
    PacketInspectorState, RemoteDaemonMeta, VerdictFilter, connect_remote_daemon, detect_control_socket,
    draw_packet_detail_modal, draw_packet_inspector, filtered_packets, format_hex_dump,
};
/// Re-exported TUI runner entry point and startup options.
pub use session::{TuiOptions, run_tui};
/// Re-exported Tab 7 Settings focus, row, and state structs.
pub use settings::{SettingRow, SettingsFocus, SettingsTabState};
/// Re-exported mutable application state container.
pub use state::AppState;
/// Re-exported Tab 1, Tab 2, Tab 3, and Tab 5 domain sub-state structs.
pub use tab_states::{ConfigTabState, FinderState, RunState, StatusTabState};
/// Re-exported configurable TUI theme palette and preset/file helpers.
pub use theme::Theme;
/// Re-exported navigation, form, and event types.
pub use types::{ActiveTab, AppAction, FinderField, FinderStatus, IpMode, RunStatus, ScanUiEvent};
