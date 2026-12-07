# TUI State Machine, Centralized `config.toml` & Remappable Keybinds

This document covers the interactive `ratatui` interface under [src/tui/](../../src/tui/) (gated behind `--features tui`, enabled by default).

## 1. Centralized App Configuration vs. `nfqws2.toml`

`zapret-rs` intentionally separates **user UI preferences** from **DPI packet strategy profiles**:

```mermaid
flowchart LR
    CLI["CLI: --config, --nfqws2-config, --theme, --lua-dir, --no-nft, --control-socket"]
    CFG["~/.config/zapret-rs/config.toml (App Preferences Hub)"]
    IMP["Imported fragments via `import`/`imports` (e.g. ./theme.toml, ./keybinds.toml)"]
    NFQ["nfqws2.toml (`nfqws2_config`) - DPI profiles, blobs, actions, hostlists"]

    CFG -- "recursive table merge" --> IMP
    CLI -- "highest precedence overrides" --> CFG
    CFG -- "nfqws2_config path" --> NFQ
```

- **Auto-detection (`is_centralized_app_config` in [app_config.rs](../../src/tui/app_config.rs)):** `--config` accepts either a centralized `config.toml` (identified by `import`, `imports`, `nfqws2_config`, `lua_dir`, `no_nft`, `control_socket`, `finder`, `hints`, `theme`, or `keybinds`) or a direct `nfqws2.toml` (identified by `profiles`, `qnum`, `fwmark`, `lua_init`, etc.). `--nfqws2-config` explicitly overrides `nfqws2_config` inside `config.toml`.
- **Recursive modular imports ([app_config_import.rs](../../src/tui/app_config_import.rs)):** Both top-level `import`/`imports` (single string or array, relative to the importing file or `~/`) and `[theme].import` merge fragments recursively up to `MAX_IMPORT_DEPTH = 16` with canonical path cycle detection. Top-level theme-only files (`theme.toml`) auto-wrap under `[theme]`, and keybind-only files (`keybinds.toml`) auto-wrap under `[keybinds]`.
- **Embedded defaults, themes & catalogs (`config/*.toml`):** Compiled-in starter defaults live in [`config/config.toml`](../../config/config.toml) (`DEFAULT_APP_CONFIG_TOML` via `OnceLock` in [app_config.rs](../../src/tui/app_config.rs)), built-in 16-slot palettes live in [`config/themes.toml`](../../config/themes.toml) ([theme_presets.rs](../../src/tui/theme_presets.rs)), starter daemon profiles live in [`config/nfqws2.example.toml`](../../config/nfqws2.example.toml), OS DNS/DoH presets live in [`config/dns.toml`](../../config/dns.toml) with optional `~/.config/zapret-rs/dns.toml` partial overlays ([dns_catalog.rs](../../src/tools/dns_catalog.rs)), and Strategy Finder rule tables live in [`config/strategies.toml`](../../config/strategies.toml) ([catalog_toml.rs](../../src/tools/strat/catalog_toml.rs)).
- **First-run generation & sparse surgical saves ([app_config_save.rs](../../src/tui/app_config_save.rs), [toml_splice.rs](../../src/tui/toml_splice.rs)):**
  - On first launch when `config.toml` is absent (`ensure_default_app_config_file`), startup writes a minimal `config.toml` pointing to `nfqws2.toml` and inserting `import = "./theme.toml"` if a sibling `theme.toml` already exists (otherwise `theme.toml` is ignored unless imported or passed via `--theme`).
  - Explicit saves from Tab 7 (`Settings`) serialize `[finder]` (`FinderPrefs`), `[hints]` (`HintsPrefs`), `[theme]`, and `[keybinds.*]` sparsely (`sparse_diff_table`, `sparse_theme_table`, `sparse_keybinds_table`), preserve `# comments`, root or `[theme].import` lines via `replace_sections`, `strip_root_assignments`, and `update_root_scalars`, validate updated `config.toml` (`parse_app_config_str`) before writing imported standalone `theme.toml`, and update `theme.toml` directly when inline `[theme]` overrides are absent. Tab 1 (`Finder`) persists `[finder]` via `save_finder_prefs_only`, and permanent hint dismissals persist `[hints]` via `save_hints_prefs_only`.
- **Contextual hint catalog & overrides ([hints.rs](../../src/tui/hints.rs), [hints_state.rs](../../src/tui/hints_state.rs), [hints_context.rs](../../src/tui/hints_context.rs), [hints_ui.rs](../../src/tui/hints_ui.rs), [ADR-0007](../decisions/0007-embedded-hints-catalog-with-optional-user-override.md)):** All tabs share one contextual hint overlay backed by `config/hints.toml` (`include_str!`), optionally overlaid on startup by `~/.config/zapret-rs/hints.toml` (or `[hints].file`) with `{key:section.field}` placeholder expansion and optional live preflight notes. Popups support auto dwell (`Auto`, default `1000ms`), manual trigger (`global.toggle_hint`, default `F1`), session mute (`Esc` / `[Esc] Hide`), and per-hint or global permanent opt-out (`global.dismiss_hint_forever` `D`, `[D] Never`, `[Mute All]`).

## 2. Remappable Keybinding Engine, Clipboard & Dynamic UI Chrome

- **Specs & matching ([keybind_spec.rs](../../src/tui/keybind_spec.rs), [keybind_schema.rs](../../src/tui/keybind_schema.rs)):** Every binding accepts a single key string (`"q"`, `"F1"`, `"Ctrl+c"`, `"Shift+Tab"`) or an array (`["Up", "k"]`) deserialized into `KeyList` across all 10 scopes (`global`, `nav`, `finder`, `run`, `inspector`, `config`, `speed`, `status`, `hostlist`, `settings`). Matching normalizes `Shift+Tab` / `BackTab` equivalence and allows printable uppercase letters (`'H'`, `'?'`) regardless of terminal `SHIFT` flag quirks. `Ctrl+c` remains guaranteed as an emergency exit in `AppState::handle_key`.
- **Clipboard & bracketed paste ([clipboard.rs](../../src/tui/clipboard.rs), [clipboard_context.rs](../../src/tui/clipboard_context.rs)):** `TerminalSession` enables terminal bracketed paste (`Event::Paste`), while `AppState::handle_clipboard_shortcut` maps `Ctrl+v` to `PasteClipboard` (`powershell Get-Clipboard` on Windows, `pbpaste` on macOS, `wl-paste`/`xclip`/`xsel` on Linux) and `Ctrl+y` (plus `y` outside Web UI passcode copy) to contextual `CopyContextText` via native clipboard helpers and OSC 52.
- **Shared layout & modal primitives ([theme.rs](../../src/tui/theme.rs), [modal.rs](../../src/tui/modal.rs), [mouse.rs](../../src/tui/mouse.rs)):** All rendered `[key]` caps in `?` ([keybinds.rs](../../src/tui/keybinds.rs)) and chrome across renderers, modals (`draw_popup_chrome`, `draw_cursor_input_box`), and mouse hit-testing (`click_windowed_row`, `split_banner_and_two_columns`) share single helper implementations derived from `state.keybinds`.

## 3. Seven-Tab Topology & Lifecycle (`src/tui/`)

`ActiveTab::SPECS` ([tabs.rs](../../src/tui/tabs.rs)) defines the seven top-level tabs rendered in the `|`-divided header bar (`1..7`, cyclic `H`/`L`, or mouse click routed through shared `AppState::switch_tab` clearing active filter, option, rebind-capture, and detail-modal flags):

| Tab | Module(s) | Responsibility |
|---|---|---|
| `1: Finder` | `state_finder.rs`, `state_finder_keys.rs`, `render_finder.rs`, `render_finder_form.rs`, `render_finder_detail.rs`, `workers.rs` | Interactive `ScanConfig` form (`domains`, HTTP/TLS1.2/TLS1.3/HTTP3, IPv4/6, `ScanLevel`, `DomainScope`), live sweep progress, scrollable `Result Detail` modal, shared contextual hint support, non-destructive `nfqws2.toml` merge |
| `2: Run` | `state_tabs.rs`, `render_run.rs`, `tab2_session.rs`, `inspect.rs`, `inspect_ui.rs`, `daemon_launch.rs`, `daemon_cycle.rs` | Local process or remote control-socket `Attached` `nfqws2`/WinDivert lifecycle, atomic telemetry gauges, filtered Packet Inspector (`/` query DSL + hex/layer detail modal), embedded Web UI status |
| `3: Config` | `render_config.rs`, `state_tabs.rs`, `editor.rs` | Scrollable syntax-highlighted `nfqws2.toml` validation view alongside live temporary `nftables` / WinDivert filter preview, `$EDITOR` suspend/resume, remote `ReloadConfig` push |
| `4: Speed Test` | `state_tabs.rs`, `speed.rs`, `speed_runner.rs`, `render_speed.rs` | Before/after throughput comparison (`daemon stopped -> probe -> daemon started -> re-probe`) across active scoped target domains and IP families |
| `5: Status` | `state_status.rs`, `status_check.rs`, `status_probe.rs`, `render_status.rs`, `install_options.rs`, `install_modal_ui.rs`, `install_actions.rs`, `debug_report.rs` | Privileges/capabilities, async-cached OS driver/`curl`/DNS health checks (`StatusProbeJob`), IPC diagnostics, DNS/DoH preset switcher (`tools/dns.rs`), clickable `[i] Install` / `[u] Uninstall` checklist modal (`HostInstallOptions` / `HostUninstallOptions` checkbox & radio toggles, `Tab`/mouse `sudo` focus swap, active daemon teardown, and Windows `--keep-bin` self-lock cleanup), redacted `zapret-rs-debug.txt` report export |
| `6: Hostlist` | `hostlist_tab.rs`, `hostlist_ops.rs`, `render_hostlist.rs`, `prompt_modal.rs` | Mode-aware Domain Manager (`DomainManagerMode` in `tools/strat/domain_toml.rs`): two-column `Auto Hostlist` (`hostlist_auto`) or `Scanned Only` (`hostlist_domains` with `[profile]` badges and `[a]`/`[m]` target profile checkbox selection + Catch-All empty-profile safety guard) paired with `Blacklist` (`hostlist_exclude`), or full-width `Blacklist` in `Catch-All` mode; live `/` filter, direct deletion (`d`/`Del`/`Backspace`), transfers (`m`/`x`), automatic attached-daemon reloads |
| `7: Settings` | `settings_tab.rs`, `settings_actions.rs`, `render_settings.rs` | Theme preset cycler, inline `nfqws2_config`/`lua_dir`/`control_socket` editors, `no_nft` toggle, contextual hint mode (`Auto`/`Manual`/`Off`) and dismissed reset, scrollable `KEYBIND_ENTRIES` table with raw `KeyEvent` capture & default reset, explicit sparse save (`s`), reload (`l`), `$EDITOR` (`e`) |

The main TUI loop ([runner.rs](../../src/tui/runner.rs), [runner_loop.rs](../../src/tui/runner_loop.rs)) drains queued terminal events per tick, ignores mouse-move bursts, skips idle terminal draws unless background workers or hint dwell timers (`has_pending_dwell`) are active, caches Tab 4 `hostlist_domains_summary`, `default_keybinds()`, and single-pass `run_controller_lines` per frame, and guards `StartDaemon`/`RestartDaemon`/`RunSpeedTest` with `daemon_action_conflict`.

### Seamless `setcap` Re-Exec ([session.rs](../../src/tui/session.rs), [session_reexec.rs](../../src/tui/session_reexec.rs))

When packet capabilities are granted interactively from the capability modal (`AuthModal` in `modal.rs`), `ReexecSnapshot` captures form inputs, persisted `FinderPrefs`, `app_config_path`, serialized sparse `app_config_toml` (theme + keybinds), and deferred `PostCapsAction` (`StartScan` or `StartDaemon`) into `ZAPRET_RS_REEXEC_STATE` alongside `ZAPRET_RS_SEAMLESS_REEXEC`, executing `exec()` cleanly without clearing or flashing the terminal screen.
