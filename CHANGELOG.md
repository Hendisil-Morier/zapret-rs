# Changelog

All notable changes to `zapret-rs` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.9.4] - 2026-12-25

### Fixed

- **TUI Config, Keybinds & Input Accuracy (`src/tui/`):** Added the missing `settings` keybind section and `control_socket` centralized config key, fixed multiline and quoted triple-quote string tracking in `toml_splice.rs`, switched `hit_substring` to character columns, and corrected the `~/.local` uninstall notice.
- **IPC Line Draining & Strategy Finder CLI (`src/control/codec.rs`, `src/tools/strat/cli.rs`):** Drained oversized IPC lines after `LineTooLong`, and reused `build_scan_base_config` and `render_scan_toml` in the Strategy Finder CLI.
- **Firewall, Windows Installer & Auto-Confirm (`src/tools/strat/nft.rs`, `src/tools/installer_win.rs`, `src/desync/auto_confirm.rs`):** Replaced `nft` tables atomically inside `nft -f -`, omitted `auto_nft` from Windows seed configs with unique temporary Task Scheduler XML paths, scoped `in_flight` auto-confirm entries by `profile_index`, and logged `SO_MARK` failures.

### Changed

- **Module Layout & Readability Cleanup:** Merged 15 cohesive micro-files across `control`, `intercepter`, `lua`, `packet`, `rawsend`, `telemetry`, `timer`, and `tools`, and grouped flat `src/tui/` modules into 16 domain subdirectories while preserving `mod.rs` re-exports.
- **Shared Helpers, Error Routing & Docs:** Routed core daemon errors through `ZapretError`, unified keybind and theme schema macros, flattened `AutoHostlistSettings`, shared `poll_fd_events` and bounded clock eviction helpers, removed dead code paths, and updated architecture and ADR file links to match the new layout.

## [2.9.1] - 2026-12-14

### Added

- **Persistent `autohostlist_debug` in `config.toml` & Tab 6/7 Controls (`config/config.toml`, `src/tui/app_config.rs`, `src/tui/hostlist_ops.rs`, `src/tui/settings_tab.rs`, `src/tools/daemon/`):** Added optional `autohostlist_debug` path configuration in centralized `config.toml` so debug log settings survive `nfqws2.toml` regenerations. Added an inline path editor/reset row on Tab 7 (`Settings`), a quick `t` toggle (`HostlistKeybinds::toggle_debug`) with `Debug Log: ON/OFF` status on Tab 6 (`Hostlist`), `--hostlist-auto-debug` propagation from TUI/in-process launches, and sibling `config.toml` fallback (`resolve_daemon_config`) for headless/systemd daemons.

### Fixed

- **Global `autohostlist.txt` Inheritance & Section-Aware Seeding (`src/lists/net_section.rs`, `src/tui/session.rs`):** Updated `read_hostlist_pool_section` so network-scoped profiles (`[ssid:...]`, `[gw:...]`, `[iface:...]`) inherit global-namespace entries from `autohostlist.txt` while preserving per-section inclusion and `!` exemption precedence over global entries, and updated `seed_autohostlists_from_domains` to insert into the matching section or global block rather than appending onto trailing `[section]` headers.

## [2.9.0] - 2026-12-13

### Added

- **Per-Network Profile Filters (`src/config/net_filter.rs`, `src/config/model.rs`, `src/config/cli.rs`):** Profiles accept `filter_ssid`, `filter_iface`, and `filter_gateway` (comma lists or arrays, `~` item negation, `*_neg` flags, normalized gateway MACs) plus global `--ssid-filter`, `--iface-filter`, and `--gateway-filter` daemon gates.
- **Live Network Discovery & Roaming Invalidation (`src/rawsend/net_identity.rs`, `src/rawsend/wlan_linux.rs`, `src/rawsend/wlan_windows.rs`, `src/desync/`, `src/conntrack/entry.rs`):** A 1 Hz `NetworkIdentityCache` reads the active interface, Wi-Fi SSID, and default-gateway MAC (`nl80211` plus procfs on Linux, `wlanapi.dll` plus `iphlpapi.dll` on Windows). A changed network bumps `network_epoch`, so tracked flows re-match their profile on the next packet. Lua `get_ifaddrs()` exposes `ssid` and daemon IPC status reports `active_network`.
- **Single-File Sectioned `autohostlist.txt` (`src/lists/net_section.rs`, `src/lists/autohostlist.rs`, `src/tools/strat/exclude.rs`):** One file stores global entries above the first header and per-network entries under `[ssid:...]`, `[gw:...]`, or `[iface:...]`. Runtime promotion, reloads, and edits keep each section intact.
- **Strategy Finder `Circular Failover` & `Network Scope` (`src/tools/strat/net_scope.rs`, `src/tools/strat/scan_render.rs`, `src/tui/finder_net.rs`, `src/tools/web/scan_job.rs`):** Tab 1 and the Web Scan view can bundle backup strategies into `circular` chains and tag generated profiles with the current SSID, interface, or gateway (`--network-scope` on the CLI). `merge_nfqws2_toml` keeps strategies from different networks side by side and orders scoped profiles ahead of global fallbacks.
- **Network Visibility (`src/tui/render_run.rs`, `src/tui/status_check.rs`, `src/tui/render_hostlist.rs`, `src/tools/web/domains_api.rs`):** Tab 2 shows an `Active Network` line, Tab 5 gains an `Active Network` check row, Tab 6 badges entries from network sections, and the Web UI shows an active-network chip and section badges on the Domains tab.

### Changed

- Replaced index-based `HintId::ALL[..]` slices in `src/tui/hints_context.rs` with explicit hint lists so new hint variants cannot shift existing rows.

## [2.8.2] - 2026-12-09

### Fixed

- **Autohostlist Teardown Guards, Trigger Reason Logging & `ct reply packets` (`src/tools/strat/nft_script.rs`, `src/conntrack/`, `src/desync/autohost.rs`, `src/lists/autohost_triggers.rs`, `src/lists/autohostlist.rs`):** Fixed `write_sport_reply_rule` to match server replies via `ct reply packets 1-6`, tracked `client_closed` and `server_hello_seen` across conntrack/probe state so client-initiated closes and post-`ServerHello` forward traffic finalize flows cleanly without counting spurious RST/FIN failures, and logged concrete failure triggers (`TcpIncomingFailReason`, retransmission threshold, or UDP packet counts) to `hostlist_auto_debug`.
- **Tab 6 `Unconfigured` State & Tab 3 Path Truncation (`src/tools/strat/domain_toml.rs`, `src/tui/render_hostlist.rs`, `src/tui/hostlist_tab.rs`, `src/tui/render_config.rs`, `src/tools/web/ops.rs`):** Added `DomainManagerMode::Unconfigured` (`No Config` / `"unconfigured"` / `HintId::HostlistUnconfigured`) when `nfqws2.toml` lacks `[[profiles]]` so Tab 6 shows an onboarding notice instead of prompting `Catch-All` blacklisting, added `format_toml_panel_title` path left-truncation so `[VALID:` / `[INVALID:` tags remain visible on long paths, and isolated host-dependent TUI tests.

## [2.8.1] - 2026-12-08

### Fixed

- **Bundled `lua_init` Path Relocation & `systemd` Failure Diagnostics (`src/tools/lua_bundle.rs`, `src/tools/daemon/`, `src/tui/daemon_systemd.rs`, `src/tui/daemon_launch.rs`):** Automatically relocate missing bundled `lua_init` script paths (`zapret-lib.lua`, `zapret-antidpi.lua`, `zapret-auto.lua`, `zapret-obfs.lua`, `zapret-pcap.lua`, `zapret-tests.lua`) to an installed bundled Lua directory during Linux/Windows daemon startup (`heal_missing_lua_init_entries`) and TUI config sync (`heal_missing_lua_init_toml`), and surface `journalctl` failure details when `zapret-rs.service` exits before binding its control socket (`diagnose_systemd_failure`, `extract_systemd_failure_detail`).
- **Tab 5 (`Status`) Install/Uninstall Checklist Modal Layout (`src/tui/install_modal_ui.rs`):** Widened the checklist modal (`install_modal_layout`) and wrapped footer key hints (`draw_modal_error_and_hints`) so action hints render without clipping on compact terminals.

## [2.8.0] - 2026-12-07

### Added

- **Mode-Aware Centralized Domain Manager (`src/tools/strat/domain_toml.rs`, `src/tui/hostlist_tab.rs`, `src/tui/hostlist_ops.rs`, `src/tui/render_hostlist.rs`, `src/tui/prompt_modal.rs`, `src/tools/web/ops.rs`):** Turned Tab 6 (`Hostlist`) and Web UI `/api/domains` into a centralized domain manager adapting to active `nfqws2.toml` structure: `Auto Hostlist` (`hostlist_auto` + `Blacklist`), `Scanned Only` (targeted `hostlist_domains` rows with `[profile]` badges, interactive `[a]` target `[[profiles]]` multi-select checkboxes, Blacklist roundtrip picker on `[x]`/`[m]`, Web `"list": "targeted"` edits, and a safety guard preventing removal of the sole remaining domain from turning a scoped profile into catch-all), and full-width `Blacklist` view in `Catch-All` configurations.

### Changed

- **Tab 5 (`Status`) Interactive Install & Uninstall Checklists (`src/tui/install_options.rs`, `src/tui/install_modal_ui.rs`, `src/tui/install_actions.rs`):** Replaced preset `Tab` cycling (`HostInstallMode` / `HostUninstallMode`) inside Tab 5's `InstallHost` and `UninstallHost` `AuthModal` overlays with composable `(o)`/`( )` radio selectors and `[x]`/`[ ]` checkboxes (`HostInstallOptions` / `HostUninstallOptions`) mapped 1:1 to CLI flags (`--prefix /usr/local`, `--symlinks`, `--no-caps`, `--systemd`, `--task`, `--service`, `--autostart`, `--keep-bin`) with dependency enforcement, `Up`/`Down`/`Space`/row-click toggling, dynamic command preview & elevation checks, and `Tab`/click focus switching between the checklist and `sudo password` input.

## [2.7.0] - 2026-12-06

### Added

- **Tab 5 (`Status`) Interactive Host Install & Uninstall (`src/tui/install_actions.rs`, `src/tools/installer.rs`):** Added `[i] Install` and `[u] Uninstall` keybindings (`StatusKeybinds`) and clickable `Component Details` bottom-border chips backed by `AuthModal` with `Tab` target/scope cycling (`~/.local`, `/usr/local + setcap`, `--systemd` on Linux; `--task`/`--service` with `--autostart`, service/task `--keep-bin` cleanup, and safe detached post-exit `.exe` removal on Windows), stopping active local daemons cleanly prior to teardown.

## [2.6.3] - 2026-12-05

### Security

- **Control Server, Web UI & Probe Hardening (`src/tools/web/`, `src/tools/strat/probe.rs`, `src/control/server.rs`):** Serialized Web `/api` config and domain-list mutations under a state mutex (`config_write_lock`), short-circuited `BlockedLocal` SSRF checks prior to spawning `curl` in `CurlProbeBackend::probe`, returned HTTP `502` when a connected daemon rejects a config reload after Web domain mutations, and offloaded Windows loopback token verification (`verify_loopback_token`) onto per-client pre-auth worker threads so stalled peers cannot block `run_accept_loop`.

### Fixed

- **Fork-Safe Active Confirmation & Web Scan Shutdown (`src/desync/auto_confirm.rs`, `src/tools/web/scan_job.rs`):** Made `AutoConfirmWorker` spawn lazily on first confirmation submission (after daemon `fork()`), added non-blocking `socket` + pre-`connect` `SO_MARK` + `poll` on Linux, joined `zapret-web-scan` cleanly during `WebServerHandle::shutdown` / `Drop`, fixed early `stop_flag` race handling, and detached `ipc.emit_event` from mutex locks.
- **IPC Bridge Ack Framing & Reconnect Backoff (`src/tools/web/ipc_bridge.rs`):** Consumed initial `Response::Ack { op: "subscribe" }` before publishing the command writer, matched `PendingCommand` ack operations cleanly, and enforced `RECONNECT_SLEEP` on every `connect_and_stream` exit.
- **Lua Conntrack & Replay Correctness (`lua/zapret-antidpi.lua`, `lua/zapret-auto.lua`, `src/lua/desync_api.rs`):** Fixed `conntrack_feed` direction XOR (`b_reverse ^ server`), handled `replay_drop` inside `tls_rec_split`, and guarded `desync.track.hostname` accesses in `standard_failure_detector`.
- **Surgical `config.toml` Saver, TUI Ergonomics & Windows Loop (`src/tui/`, `src/intercepter/windivert.rs`):** Preserved `[theme].import = "./theme.toml"` across surgical saves, stripped conflicting root dotted/inline keys before splicing `[sections]`, validated updated `config.toml` prior to overwriting imported `theme.toml`, cached per-frame `Speed` domains and default keybinds, removed double `run_controller_lines` construction per frame, unified header tab clicks with keyboard edit/popup resets, guarded `StartDaemon` against active `SpeedJob` / `DaemonCycle`, and fixed `WinDivertIntercepter::poll_step` to fall through to `WaitForSingleObject` cleanly while preserving `Duration::ZERO`.

### Performance

- **Bounded O(1) Pools & Hardware-Accelerated QUIC Crypto (`src/conntrack/`, `src/lists/`, `src/timer/`, `src/crypto/`, `src/protocol/quic_crypto.rs`):** Replaced $O(N)$ eviction scans in `ConntrackPool` and `IpCache` with $O(1)$ second-chance Clock eviction (and $O(1)$ FIFO in `HostFailPool`), made `CtrackEntry::lua_state` lazy, bounded `TimerPool` (`DEFAULT_MAX_TIMERS = 4096`) and `_G.autostate` (`MAX_AUTOSTATE_HOSTS = 4096`), added runtime-dispatched x86_64 AES-NI + PCLMULQDQ AES-GCM acceleration, and eliminated heap allocations in QUIC HKDF.
- **Zero-Copy Packet Dispatch, Early TCP Cutoff & Idle Telemetry (`src/packet/view.rs`, `src/desync/`, `src/lua/`, `lua/`):** Added borrowed `DissectedPacketView<'_>` dispatch with lazy `SynOptions`, short-circuited already cut-off TCP flows right after `play_prolog`, pre-built static `action.args` Lua tables at init, reused `dis.payload` string handles for `reasm_data`, eliminated `in_list` `string.gmatch` allocation in `zapret-lib.lua`, and tracked zero-subscriber daemon counters via allocation-free `PacketVerdict`.

## [2.6.2] - 2026-12-04

### Changed

- **Ignore Bare IP Literals in `autohostlist` Discovery (`src/lists/autohostlist.rs`, `src/desync/rediscovery.rs`, `src/config/profile_schema.rs`):** Added `hostlist_auto_ignore_ip` (enabled by default, `ignore_ip: true`) so flows with `hostname_is_ip = true` or bare IPv4/IPv6 hostnames are excluded from failure tracking, synthetic retransmission resets, background `confirm_block` probes, and `autohostlist.txt` promotion unless explicitly opted in with `hostlist_auto_ignore_ip = false`.

## [2.6.1] - 2026-12-03

### Added

- **TUI Mouse Capture Opt-Out (`config.toml` `mouse`, `--no-mouse`):** Added `mouse = true|false` in `config.toml` ([app_config.rs](src/tui/app_config.rs)) and `--no-mouse` ([zapret_rs.rs](src/bin/zapret_rs.rs), [session.rs](src/tui/session.rs)) to disable terminal mouse capture cleanly when native drag-selection is preferred.

### Fixed

- **Header Tab Hitbox Alignment (`src/tui/render.rs`, `tests/tui_mouse.rs`):** Disabled `ratatui`'s default extra 1-cell per-tab padding (`.padding("", "")`) on `Tabs::new(...)` so rendered tab widths match `TabSpec::hit_width` and `handle_header_click` across wide and compact terminal widths without drifting or prematurely clipping `7: Settings`.
- **Hint Popup Dismissal & Event-Loop Mouse Dispatch (`src/tui/hints_ui.rs`, `src/tui/runner_loop.rs`):** Dismissed contextual hint overlays cleanly when clicking inside their popup body, routed mouse-returned `AppAction`s (including `SaveHintsPrefs`, `SubmitModal`, and `SubmitPrompt`) through `handle_tui_key_action`, and prevented `MouseMoved` / `Drag` bursts from exhausting the per-frame input batch budget ahead of clicks or wheel ticks.
- **Modal Mouse Support (`src/tui/mouse_modals.rs`, `src/tui/modal.rs`, `src/tui/prompt_modal.rs`, `src/tui/keybinds.rs`, `src/tui/theme.rs`):** Added footer button-chip clicks, outside-box dismissal, and wheel scrolling across `AuthModal`, `PromptModal`, `KeybindsModal`, `PacketDetailModal`, and `FinderResultDetailModal` while keeping inside-body clicks open.
- **Tab 1–7 Scroll, Windowing & Click Ergonomics (`src/tui/mouse_tabs.rs`, `src/tui/render_status.rs`, `src/tui/settings_actions.rs`, `tests/tui_mouse_render.rs`):** Kept active Tab 1 `Setup` text edits intact on wheel scroll, gated Tab 1 Results / Tab 2 Inspector row-click detail popups behind prior panel focus, clamped Tab 3 Config `toml_scroll` and `nft_scroll` to actual rendered line counts, aligned Tab 5 Status rendering and clicks with `visible_window` pagination, and enabled single-click toggle/cycle activation (plus two-click path edit and keybind capture) on Tab 7 Settings.

## [2.6.0] - 2026-11-30

### Added

- **Zero-UAC Windows Task Scheduler & Native SCM Service (`src/tools/installer_win.rs`, `src/tools/daemon/win_service.rs`, `src/control/socket.rs`):** Added `zapret-rs install/uninstall --task` (user-context `HighestAvailable` Scheduled Task XML via `schtasks.exe`), `zapret-rs install/uninstall --service` (`LocalSystem` Win32 Service via `sc.exe`), `--autostart` logon/boot triggers, native Win32 SCM `ServiceMain` lifecycle handling (`--windows-service`), and `%ProgramData%\zapret-rs\control.sock` IPC fallback discovery (`collect_control_socket_candidates`).
- **Unelevated Windows TUI Launch & On-Demand UAC Elevation (`src/runtime/win_elevate.rs`, `src/tui/daemon_launch.rs`, `src/tui/modal.rs`, `src/tui/actions.rs`, `src/tui/status_probe.rs`):** Updated Tab 2 `r` to launch an installed Windows Service (`sc start`) or Scheduled Task (`schtasks /run`) with zero UAC prompts (falling back to a hidden `ShellExecuteExW` `"runas"` child daemon that attaches cleanly over loopback IPC), unlocked `[Enter] Elevate via UAC` on `g` / `GrantCaps`, and added cached Windows Service / Task status notes on Tab 5.

### Changed

- **Windows Installer Modularity (`src/tools/installer_win.rs`, `src/tools/installer_sys.rs`):** Split Windows host integration (`WinDivert` driver cleanup, `sc.exe`, and `schtasks.exe`) out of `installer_sys.rs` into dedicated `installer_win.rs` while keeping public `zapret_rs::tools` exports intact.

## [2.5.0] - 2026-11-30

### Added

- **Embedded `config/` Default & Example TOML Catalogs (`config/*.toml`):** Backed TUI startup fallback defaults with compiled [`config/config.toml`](config/config.toml) (`DEFAULT_APP_CONFIG_TOML`), added schema-validated [`config/nfqws2.example.toml`](config/nfqws2.example.toml) as a starter daemon profile, externalized built-in 16-slot palettes into [`config/themes.toml`](config/themes.toml) ([theme_presets.rs](src/tui/theme_presets.rs)), externalized Strategy Finder foolings and candidate tables into [`config/strategies.toml`](config/strategies.toml) ([catalog_toml.rs](src/tools/strat/catalog_toml.rs)), and externalized OS DNS/DoH resolver presets into [`config/dns.toml`](config/dns.toml) with optional `~/.config/zapret-rs/dns.toml` partial overrides and custom resolvers ([dns_catalog.rs](src/tools/dns_catalog.rs)).

### Fixed

- **Windows `uninstall` WinDivert Cleanup (`src/tools/installer.rs`, `src/tools/installer_sys.rs`):** Updated `zapret-rs uninstall` on Windows to stop and delete lingering `WinDivert` / `WinDivert1.4` kernel driver services via `sc.exe` before removing `WinDivert.dll` and `WinDivert*.sys` files under `<prefix>/bin` and the running portable executable directory.

## [2.4.0] - 2026-11-29

### Added

- **Unified TUI Contextual Hint Popups (`config/hints.toml`, `src/tui/hints*.rs`, `docs/decisions/0007-embedded-hints-catalog-with-optional-user-override.md`):** Replaced Tab 1's isolated hover tooltip (`FinderHoverState`) with a cross-tab contextual help overlay (`resolve_hint_context`, shared `split_run_tab_rows`, `hints_ui`) covering Tabs 1 through 7, backed by compiled defaults in `config/hints.toml`, optional partial runtime overrides in `~/.config/zapret-rs/hints.toml`, live `{key:section.field}` placeholder expansion, and status preflight notes.
- **Hint Visibility Lifecycle, Global Toggle & `[hints]` Persistence (`src/tui/keybind_schema.rs`, `src/tui/app_config*.rs`, `src/tui/settings_*.rs`):** Added remappable `global.toggle_hint` (`F1`), session mute (`Esc` or clickable `[Esc] Hide`), per-hint permanent opt-out (`D` via `global.dismiss_hint_forever` or `[D] Never`), global `[Mute All]`, sparse `[hints]` persistence (`mode`, `dwell_ms`, `dismissed`, optional `file`), and Tab 7 `Settings` controls to cycle hint mode (`Auto` / `Manual` / `Off`) and reset dismissed hints.

## [2.3.0] - 2026-11-29

### Added

- **Tab 1 Result Detail Modal (`src/tui/render_finder_detail.rs`, `src/tui/state_finder_keys.rs`, `src/tui/mouse.rs`, `src/tui/mouse_tabs.rs`, `src/tui/clipboard_context.rs`):** Added a centered Result Detail popup for Strategy Finder `Results` rows, opened via `Enter`, `d`, or a second click on an already-selected row (`click_windowed_row`), displaying untruncated baseline failures, candidate counts, and scrollable matched strategy actions (`Up`/`Down`/wheel scroll, `y`/`Ctrl+y` full-record copy, `Esc`/`d`/`Enter`/click close), sharing centered shell rendering via `render_detail_modal_shell` (`src/tui/theme.rs`, `src/tui/inspect_ui.rs`).

## [2.2.2] - 2026-11-29

### Fixed

- **Windows DoH UDP Fallback (`src/tools/dns.rs`):** Switched Windows `netsh dns add/set encryption` registration (`build_windows_doh_args`) from `udpfallback=no` to `udpfallback=yes`, preventing system-wide `getaddrinfo` / `curl` DNS blackouts when a DoH endpoint is unreachable on TCP/443.
- **Skip Wasted Sweeps on `curl` Code 6 DNS Failures (`src/tools/strat/probe_classify.rs`, `src/tools/strat/runner.rs`, `src/tui/`, `src/tools/web/scan_job.rs`):** Added `ProbeOutcome::is_dns_failure` and `baseline_log_tag` to skip strategy sweeps when baseline resolution fails (`code 6` or local sinkhole IPs), surfacing `DNS failed` / `dns-failed` indicators and per-domain warnings across TUI, CLI, and Web UI logs.
- **Responsive Windows TUI Event Loop & Async Status Probes (`src/tui/runner_loop.rs`, `src/tui/status_probe.rs`, `src/tui/status_check.rs`, `src/tui/state_tabs.rs`, `src/control/transport.rs`):** Batched up to `64` queued terminal events before drawing, suppressed idle and mouse-move redraws, moved slow external `WinDivert`/`nft`/`curl`/`netsh` checks into a pre-warmed background `StatusProbeJob` (reusing `parse_curl_http3_feature` so `curl --version` spawns once), updated Tab 5 DNS preset cycling purely in memory, and bounded Windows loopback control-socket probes with a `100ms` connect timeout.

## [2.2.1] - 2026-11-29

### Changed

- **Workspace-Wide DRY Refactoring & Developer Guidelines (`AGENTS.md`, `docs/`):** Consolidated `FinderPrefs` mappings across `FinderState` and `ReexecSnapshot` (`src/tui/tab_states.rs`, `src/tui/state.rs`, `src/tui/session_reexec.rs`), extracted shared daemon runtime helpers (`src/tools/daemon/common.rs`), unified CLI subcommand runners (`src/tools/multicall.rs`), consolidated TUI modal/mouse/layout primitives (`modal.rs`, `mouse.rs`, `theme.rs`, `actions.rs`), and deduplicated L4 checksums (`src/packet/checksum.rs`), autohostlist triggers (`src/desync/autohost.rs`), profile list builders (`src/desync/profile_state.rs`), `IpBits` (`src/lists/ipset.rs`), and `nft` elevation (`src/tools/strat/nft.rs`). Added [AGENTS.md](AGENTS.md) and updated `README.md` / architecture docs with formatting, cross-target Clippy, hygiene, and `jscpd` checks.

## [2.2.0] - 2026-11-29

### Added

- **Cross-Platform TUI Copy & Paste (`src/tui/clipboard.rs`, `src/tui/clipboard_context.rs`):** Added bracketed paste (`Event::Paste`), `Ctrl+v` OS clipboard paste (`powershell` on Windows, `pbpaste` on macOS, `wl-paste`/`xclip`/`xsel` on Linux) into focused Finder inputs, modals, inline filters, and Settings editors, plus contextual `y` / `Ctrl+y` copying across all tabs via native clipboard tools and OSC 52.
- **Persistent `[finder]` Preferences (`src/tui/app_config.rs`, `src/tui/app_config_save.rs`):** Persisted Strategy Finder protocol toggles, IP mode, scan level, stop-on-first, and domain scope surgically under `[finder]` in `~/.config/zapret-rs/config.toml` across exits, Tab 7 saves, and reloads.

### Fixed

- **Windows IPv6 DNS/DoH, Installer Paths & Mode Labels (`src/tools/dns.rs`, `src/tools/installer.rs`, `src/tui/render_run.rs`):** Configured both IPv4 and IPv6 DNS servers with `autoupgrade=yes` DoH registration on Windows adapters, updated `"Encryption settings for <ip>"` header parsing, switched Tab 2 mode label to `WinDivert`, and updated `installer.rs` Windows artifact paths.
- **Loopback DNS Sinkhole Diagnostics (`src/tools/strat/probe.rs`, `src/tools/strat/runner.rs`):** Surfaced explicit loopback/blocked DNS failures when `curl` exits with connect failure (`code 7`) against `127.0.0.1`/local IPs and skipped futile strategy sweeps for DNS-blocked targets.
- **Consistent TUI Mouse Selection & 1-Row Scrolling (`src/tui/mouse.rs`, `src/tui/mouse_tabs.rs`, `src/tui/render_speed.rs`):** Added Tab 5 (`Status`) left-click row selection, aligned Tab 1 (`Results`) and Tab 4 (`Speed`) visible window offsets with mouse hit-testing, and standardized table/list wheel scrolling to 1 row.

## [2.1.0] - 2026-11-28

### Changed

- **Formatting, Complexity & Clone Gates (`rustfmt.toml`, `clippy.toml`, `.jscpd.json`):** Added `chain_width = 0` to [rustfmt.toml](rustfmt.toml) so multi-step field/method chains wrap onto one call per line across the workspace, introduced [clippy.toml](clippy.toml) with `cognitive-complexity-threshold = 15` and `too-many-lines-threshold = 200`, and added [.jscpd.json](.jscpd.json) targeting `src/`.
- **Worker, Config & TLS Helper Extraction (`src/tui/workers.rs`, `src/config/`, `src/protocol/tls_mod.rs`):** Deduplicated `ActiveScan`/`ActiveDaemon` shutdown (`shutdown_worker_handle`) and live catcher loops (`run_live_catcher`) in `src/tui/workers.rs`, consolidated repetitive `if let Some` option assignments behind `assign_some`, `assign_cloned_some`, and `copy_some_fields!` across `src/config/schema.rs`, `src/config/profile_schema.rs`, and `src/config/cli.rs`, and extracted `apply_sni_override` and `apply_rnd_sni` from `apply_sni_mods` in `src/protocol/tls_mod.rs`.
- **Module Decomposition for Logical Line Caps:** Extracted `src/desync/profile_exec.rs` (`DesyncEngine` profile action runner), `src/tools/strat/catalog_rules.rs` (`StrategySpec` catalog expansion rules), `src/tui/mouse_tabs.rs` (Tab 1–4 mouse routing), `src/tui/render_run.rs` (Tab 2 controller/telemetry cards and shared log widget), `src/tui/render_finder_form.rs` (Tab 1 setup form and `windowed_text`), `src/tui/state_finder_keys.rs` (Tab 1 navigation, toggles, and text cursor editing), and `tests/tui_inspector.rs` (split from `tests/tui_app.rs`) alongside helper splits across integration tests.

### Docs

- Updated [README.md](README.md) and architecture/ADR docs under `docs/` to reflect `clippy.toml`, `rustfmt.toml` (`chain_width = 0`), and the decomposed module layout.

## [2.0.0] - 2026-11-28

### Added

- **Centralized `config.toml`, Modular `import`, & Tab 7 (`Settings`):** Added `~/.config/zapret-rs/config.toml` to centralize `nfqws2_config`, `lua_dir`, `no_nft`, `control_socket`, `[theme]`, and `[keybinds.*]`, with recursive `import` / `imports` resolution for standalone `theme.toml` and `keybinds.toml` fragments (plus circular import rejection). Added Tab 7 (`7: Settings`) for interactive preset cycling, path/option editing, live keybind capture, and comment-preserving sparse saves (`s`), alongside `--config` auto-detection (`config.toml` vs. `nfqws2.toml`), `--nfqws2-config` override, and `setcap` re-exec preservation.
- **Fully Remappable TUI Keybindings (`src/tui/keybind_spec.rs`, `src/tui/keybind_schema.rs`):** Made all global, directional (`[keybinds.nav]`), Packet Inspector, and per-tab bindings remappable via single key strings or arrays (including `Ctrl+`/`Alt+`/`Shift+` chords), with dynamic keycap updates across the footer, `?` help popup, tab hint bars, Web UI banners, and mouse click offsets.
- **Cyclic `H` / `L` Tab Navigation & Bidirectional Tab 6 Moves:** Bound `H` and `L` globally to cycle backward and forward across all seven top-level tabs, and extended `m`/`x` on Tab 6 to move selected entries in both directions between **Auto Hostlist** and **Blacklist**.

### Changed

- **TUI Helper Consolidation & Code Quality Gates:** Unified clamped centered popup sizing, scrollable table/list viewport slicing (aligning renderers with Finder/Inspector mouse hit-testing), vertical navigation key ladders/clamping, inline text-buffer editing, and runner-side remote reload forwarding across `src/tui/`, paired with Allman formatting (`rustfmt.toml`), strict Clippy lints, and structural checks in `tests/repo_hygiene.rs`.

### Fixed

- **Bare IP Hostlist Management (`src/tools/strat/exclude.rs`):** Separated `parse_hostlist_entry` from `parse_clean_domain` so Tab 6 and Web UI Auto Hostlist / Blacklist operations accept bare IPv4/IPv6 entries while probe and Web UI URL validation continues blocking raw IPs and `localhost`.
- **Tab 6 Empty-State Wrapping & Help Ranges:** Wrapped empty-column instructions cleanly in `src/tui/render_hostlist.rs`, kept narrow header titles unclipped, and updated the `?` global keybindings summary from `[1..5]` to `[1..7/H/L]`.

### Removed

- **Global `t` Theme Shortcut & Legacy Compatibility Shims:** Removed `[keybinds.global].cycle_theme` (`t`), `[t] <theme>` footer chip/click handling (moved exclusively to Tab 7 `Settings`), implicit `~/.config/zapret-rs/theme.toml` fallback reads/writes (`resolve_theme(None)`, `save_theme_to_default_path`, `Theme::to_toml`; use `import = "./theme.toml"` or `--theme`), and unused compatibility wrappers (`AppState::nft_preview_script`, `PacketInspectorState::handle_key`, `adjust_log_scroll`, and `adjust_pane_scroll`).

### Docs

- Updated [README.md](README.md) to reference `releases/latest` instead of hardcoded `v1.4.2` tags, expanded the TUI overview to all seven tabs, and added architecture guides and ADRs under `docs/`.

## [1.4.4] - 2026-11-27

### Added

- **Interactive TUI Auto Hostlist Tab (`6: Hostlist`):** Added a dedicated Tab 6 (`src/tui/hostlist_tab.rs`, `src/tui/render_hostlist.rs`) with side-by-side cursor-selectable **Auto Hostlist** and **Blacklist** columns, keyboard and mouse row selection, live `/` substring filtering, direct single-key removal (`d`/`Delete`/`Backspace`) without retyping domain names, one-key Auto Hostlist to Blacklist moves (`x`/`m`), and automatic `autohostlist` reload syncing with attached daemons.

### Changed

- **Cleaner TUI Tab 3 Layout & Modal Removal:** Focused Tab 3 (`Config`) exclusively on `nfqws2.toml` and `nftables`/WinDivert filter previews, consolidated top-bar status width calculations in `ActiveTab::header_status_width`, and removed the old `PromptKind::RemoveListDomain` typing prompt.

## [1.4.3] - 2026-11-27

### Added

- **Enhanced Autohostlist Discovery & Active DPI Confirmation (`src/lists/`, `src/desync/auto_confirm.rs`):** Extended passive autohostlist triggers to catch `TH_RST` forged at `server.seq0`, unencrypted TLS fatal `Alert` records, premature empty `TH_FIN` teardowns, `HTTP 451`, and external `<meta http-equiv="refresh">` HTML block stubs. Added per-host burst coalescing (`hostlist_auto_fail_cooldown`, default `2s`), public-suffix-safe sibling subdomain promotion (`hostlist_auto_sibling_threshold`, default `2`), and an opt-in background TCP/TLS/HTTP confirmation worker (`hostlist_auto_confirm`).

### Changed

- **Architecture, Crypto Cleanup & Error Ergonomics:** Replaced runtime `ring` usage in QUIC Initial decryption with internal pure-Rust crypto primitives (moving `ring` to `[dev-dependencies]`), introduced top-level `ZapretError` and shared `DaemonError`, decomposed TUI `AppState` into domain tab sub-states (`FinderState`, `RunState`, `ConfigTabState`, `StatusTabState`), removed unused `intercepter` shims, and decoupled internal crate modules into a strict acyclic dependency graph.

### Security

- **Privilege, Filesystem, and Installer Hardening:** Restricted `nft`, `sudo`, `setcap`, `systemctl`, and daemon launches to verified root-owned system directories, cleared ambient capabilities properly across privilege transitions, limited directory ownership transfers to newly created leaf directories via `O_NOFOLLOW`, locked `setcap` target binary permissions before granting capabilities, rejected systemd template control characters and CWD `./lua` probing, and stopped exposing the live Web UI pairing passcode in diagnostics and `zapret-rs-debug.txt`.
- **Web UI and `strat_finder` Validation:** Blocked Slowloris 1-byte reads with bounded request deadlines, enforced `Host`/`Origin`/`Sec-Fetch-Site`/CSP guards (including `--no-auth`), rate-limited `/api/login` failures, confined `POST /api/config` and `/api/domains` paths to the config directory, added `--globoff` plus SSRF/domain character validation in connectivity probing, and avoided blocking interactive `sudo` during `WebScanJob::start`.
- **Wire Hostname, Lua, and Flood Bounds:** Enforced `ChunkMode::Text` on Lua script/inline loading, reclaimed dropped `mlua::RegistryKey` slots via `lua.expire_registry_values()`, rejected directive/control characters in extracted TLS/HTTP/DNS hostnames, capped `HostFailPool` and `autohostlist` growth, added oldest-entry eviction on full `ConntrackPool` and `IpCache`, protected active flows against unexpected reverse `SYN` resets, bounded global reassembly and delayed packet buffers at 32 MiB, and capped per-tick NFQUEUE batch draining.

### Fixed

- **Windows `WinDivert`, Port Intervals, Live Reload, and Control IPC:** Pinned heap `OVERLAPPED` state across cancelled async I/O, restricted `WinDivert` DLL loading to safe search paths, used aligned `repr(C)` socket addresses, disarmed superseded firewall guards across reloads while rebinding `WinDivert` filters on port changes, preserved port intervals in `nftables`/`WinDivert` filter rules and `ipset_ip` checks, restored blocking mode and stateful `LineReader` framing on control streams, fixed shared-`Arc` Web IPC shutdown, and fixed an out-of-bounds `ClientHello` panic in `tls_mod`.
- **Speed Test Probing, Startup Ordering & Ambient Caps:** Probed all selected IP families on Tab 4 Speed Test, bound `nftables` queue rules before opening the control socket, preserved systemd ambient `CAP_NET_ADMIN` alongside file capabilities, and skipped `sudo` re-exec under `NoNewPrivileges`.

### Performance

- **Hot-Path Overhead Reduction:** Cooldown-limited per-profile hostlist and ipset `stat(2)` checks to 1 second (bypassed on explicit reload), cached Lua action callbacks as registry handles instead of per-packet `_G` lookups, and gated TUI live worker packet capture on inspector visibility and `Pass` sampling.

## [1.4.2] - 2026-11-26

### Added

- **Expanded Tab 5 Status & Debug Report Diagnostics:** Added `Strategy Scan` and `Speed Test` summary rows to Tab 5 (`Status`), refreshed Tab 5 checks automatically whenever switching to Tab 5, and expanded `zapret-rs-debug.txt` (`[d]`) with live component checks, `DNS Preset`, attached `Daemon Info`, `Speed Test Results`, `Strategy Finder Results` (with covered profiles), and `Active Config (nfqws2.toml)`.

### Fixed

- **Windows WinDivert Raw Injection (`SEND_ONLY` Flag & Checksums):** Fixed `WINDIVERT_FLAG_SEND_ONLY` from `0x0004` (`WINDIVERT_FLAG_RECV_ONLY`) to `0x0008` in `src/intercepter/windivert_ffi.rs` so `WinDivertSender` no longer fails all raw packet sends with `os error 87` (`ERROR_INVALID_PARAMETER`). Updated `WinDivertAddress::outbound` with `SubIfIdx` and `IPChecksum`/`TCPChecksum`/`UDPChecksum` flags, supported `"IfIdx.SubIfIdx"` in `parse_ifout_indices`, and skipped `calc_checksums` on `WinDivertSender::send` so `badsum` fake packets keep intentionally invalid checksums.
- **Tab 5 Inline Hint Bar Cleanup & Regression Guards:** Removed the duplicate inline `styled_key_hints` row from Tab 5's `Component Details` pane (`src/tui/render_status.rs`) and added structural and render assertions in `tests/repo_hygiene.rs` and `tests/tui_status.rs` preventing inline keybind bars inside tab panels.

### Docs

- Updated [README.md](README.md) with `v1.4.2` download artifacts and expanded Tab 5 diagnostic rows.

## [1.4.0] - 2026-11-26

### Added

- **OS DNS & DoH/DoT Preset Manager (`src/tools/dns.rs` & Tab 5):** Added `zapret-rs dns <status|cloudflare|google|quad9|adguard|auto>` and Tab 5 `[n]`/`[a]` controls (with confirmation dialog) configuring Windows `netsh` DoH + DNS or Linux `systemd-resolved` DNS + DoT and reverting cleanly to DHCP (`auto`).
- **One-Key Debug Report Export (`[d]` on Tab 5):** Added `zapret-rs-debug.txt` exporter (`src/tui/debug_report.rs`) capturing version, OS/arch, privileges, all component checks, counters, and trailing `Live Scan Log` / `Daemon Log` lines.
- **Worker Telemetry & `curl` Exit Hints:** Strategy Finder now logs the active `WinDivert` filter or `NFQUEUE` queue at startup, counts captured packets and `rawsend` successes/errors (with `last_err`), and labels common `curl` exit codes (`code 6 [DNS resolve failed]`, `code 23 [output write error]`, etc.).

### Fixed

- **Windows Strategy Finder `curl` Sink & Filter:** Switched `curl.exe` output sink from `/dev/null` to `NUL` on Windows, restricted Strategy Finder's WinDivert filter to TCP `80, 443` and UDP `443` so UDP/53 DNS traffic is never intercepted, and updated `WinDivertRecvEx` to use `GetOverlappedResult` for transfer length and caller-owned `pAddrLen`.
- **Windows `lua_init` Paths & Daemon Launch:** Stripped `\\?\` verbatim prefixes from `lua_init` paths, added exe-relative/CWD fallback for stale `zapret-*.lua` paths in `nfqws2.toml`, included `default_control_socket_path()` in non-Unix IPC discovery, resolved `nfqws2.exe`, and surfaced child `stderr` immediately if a Windows daemon fails during startup.
- **TUI State Modularity:** Moved `set_active_toml` into `src/tui/state_tabs.rs` and restored clean multi-line formatting in `src/tui/state.rs`.

## [1.3.1] - 2026-11-26

### Fixed

- **Windows Strategy Finder Overlapped I/O (`WinDivertRecvEx`):** Replaced synchronous blocking `WinDivertRecv` with overlapped `WinDivertRecvEx` + `WaitForSingleObject`, unblocking `WorkerCmd::Swap` acknowledgments during Strategy Finder sweeps even when no network traffic is present.
- **Narrow-Terminal TUI Layout & Wrapping:** Added compact header tab labels (`1:Find`, `2:Run`, `3:Cfg`, `4:Spd`, `5:Stat`) on narrow terminals, auto-sized the Tab 2 controller height for wrapped profile lists, wrapped long `Live Scan Log` / `Daemon Log` lines, shortened Tab 5's `curl` summary, and added `Left`/`Right` (`h`/`l`) horizontal scrolling on Tab 5 `Summary` cells.

### Docs

- Updated [README.md](README.md) with Tab 5 (`Status`), prebuilt Linux/Windows GitHub Release archives, and Windows Terminal (Admin) launch instructions.

## [1.3.0] - 2026-11-26

### Added

- **Operational Component Status Tab (`5: Status`):** Added Tab 5 displaying live `[OK]` / `[WARN]` / `[ERR]` health checks for Privileges, Packet Driver (`WinDivert` / `nftables` + `NFQUEUE`), Lua Scripts, `curl` Probe (including HTTP/3 detection), Config (`nfqws2.toml`), and Daemon & IPC (`zapret-rs.service` on Linux), with `[r]` refresh and remediation details.
- **Release Packaging CI:** Added `release-linux` (`tar.gz`) and `release-windows` (`zip` bundling `WinDivert.dll`, `WinDivert64.sys`, and license) workflows with shared `Swatinem/rust-cache@v2` and `actions/cache@v4` caching on `v*` tags.
- **Keep Existing Merge Option:** Added `[k] Keep Existing` to the post-scan merge modal so users can discard a new scan config and preserve their existing `nfqws2.toml`.

### Changed

- **Windows TUI Engine Labels:** Tab 2 headers, controller panel, help popup, and run logs now display `WinDivert` instead of `nfqws2` on Windows.

### Fixed

- **WinDivert Packet Injection:** Resolved `IfIdx` via Win32 `GetBestInterfaceEx` (`iphlpapi.dll`) when `ifout` is absent and ran `WinDivertHelperCalcChecksums` before `WinDivertSend` to fix silent injection failures and NIC checksum offloading.
- **Windows Console & Error Reporting:** Forced `CP_UTF8` (`65001`) at TUI startup, used ASCII `<`/`>` scroll arrows on Windows `conhost.exe`, improved `Scan Progress` gauge contrast, reported `"WinDivert packet interception failed"` instead of Linux `NFQUEUE` on Windows, bundled `tests/fixtures/fake/*.bin`, and gated Linux/Unix-only integration tests and benchmarks.

## [1.2.1] - 2026-11-26

### Added

- **Loopback IPC Token Authentication:** Added per-session 32-character hex token authentication with constant-time XOR verification for non-Unix (Windows) loopback control connections.
- **GitHub Actions CI:** Added `.github/workflows/ci.yml` running Linux `clippy`, `--no-default-features`, `nextest`, and Windows `x86_64-pc-windows-gnu` build checks.

### Fixed

- **Windows TUI Privilege & Firewall Flow:** Replaced Linux `sudo` / `nftables` prompts and `sudo setcap` modals on Windows with `WinDivertFirewallBackend` and an Administrator privileges notice.
- **WinDivert Clean Shutdown:** Implemented `Sync` on `WinDivertHandle` and added a scoped stop-watcher to unblock `WinDivertRecv` during shutdown.
- **Installer Symlink Replacement & Test Stability:** Fixed `zapret-rs install` to replace pre-existing destination symlinks before `setcap`, stabilized `mdig` passthrough output ordering in tests, and resolved bundled `lua/` test paths via `CARGO_MANIFEST_DIR`.

## [1.2.0] - 2026-11-26

### Added

- **Unified Multicall Binary & Built-in Installer:** Consolidated `nfqws2`, `strat_finder`, `ip2net`, `mdig`, and the TUI into a single `zapret-rs` executable with `argv[0]` symlink routing, bundled `lua/*.lua` XDG extraction, and `install` / `uninstall` subcommands (`--symlinks`, `--systemd`).
- **Experimental Windows Support (WinDivert):** Added dynamic `LoadLibraryW` WinDivert 2.2 bindings (`WinDivertIntercepter`, `WinDivertSender`, `WinDivertFirewallBackend`), `SetConsoleCtrlHandler` signal handling, Win32 `TokenElevation` checks, loopback TCP control IPC, and `daemon` / `scan` / TUI wiring for `x86_64-pc-windows-gnu`.
- **TUI Speed Test, Mouse Support, Domain Scope & Themes:** Added Tab 4 before/after `curl` speed comparison, mouse click and scroll wheel support across all four tabs, Tab 1 `Domain Scope` (`Scanned Only`, `All Domains`, `Auto Hostlist`) with non-destructive profile merging, Tab 3 live Auto Hostlist viewer, Tab 2 packet inspector `/` query filter, configurable themes, and `R` daemon restart.
- **`systemd` Integration & `nftables` Improvements:** Added `contrib/systemd/` service and path-watcher units, ambient `CAP_NET_ADMIN` preservation for `--nft`, and `nft` forward-chain / `tailscale0` egress handling.

### Changed

- **OS-Agnostic Core & `src/tools/` Reorganization:** Decoupled `PacketIntercepter`, `PacketSender`, `FirewallBackend`, `ControlStream`, monotonic clock, writable directory, and privilege helpers from Linux-specific syscalls; grouped `src/tools/` into `daemon/`, `mdig/`, and `strat/` subdirectories.
- **User-Focused README:** Rewrote [README.md](README.md) with quick-start install, TUI, CLI, and Windows instructions.

### Fixed

- **Daemon Startup & Restart Races:** Bound the control socket before installing auto-`nft` rules, switched `start_via_systemd` to `systemctl restart` to avoid `Type=simple` deactivation races, stopped active daemons before Strategy Finder scans, and deduplicated slot-wide `AllDomains`/`AutoHostlist` profiles.

## [1.1.0] - 2026-11-25

### Added

- **Live Config Reload (`reload_config` & Tab 3 Push):** Added `reload_config` wire command validating replacement TOML via `AppConfig::from_toml_str`, rejecting immutable `qnum`/`fwmark` changes cleanly, and hot-swapping `DesyncEngine` profiles via `replace_profiles` with status profile refresh; added `[p] Push Config` on Tab 3 when attached.
- **Standalone Auto `nftables` Flag (`nfqws2 --nft` / `auto_nft`):** Added `--nft` (`auto_nft = true` in TOML) so standalone `nfqws2` can install `table inet zapret_strat_finder` for configured queue/fwmark/ports at startup, refresh ports on `reload_config`, and delete the table cleanly on exit.
- **Daemon Control Socket Server (`nfqws2`):** Added local Unix domain socket IPC (`src/control`) authenticated via `0600` permissions and `SO_PEERCRED` same-UID verification, exposing `hello`, `status`, `subscribe`/`unsubscribe`, `reload_lists`, and `stop` over newline-delimited JSON. Added `--control-socket <PATH|off|default>` (`control_socket` in TOML, defaulting to `$XDG_RUNTIME_DIR/zapret-rs/control.sock` or `/run/zapret-rs/control.sock`) and `--control-pass-sample <N>` (`control_pass_sample` in TOML, defaulting to `20`).
- **TUI Remote Attach Mode (`zapret-rs` Tab 2):** Added automatic control socket discovery and live telemetry streaming in [src/tui/remote.rs](src/tui/remote.rs), showing `ATTACHED` status with remote PID/profiles without managing `nftables`, supporting `--control-socket <PATH>`, `x` to detach, `l` to reload daemon lists, and `S` with a confirmation dialog to stop the daemon.

### Changed

- **Shared Telemetry Module (`src/telemetry`):** Extracted `PacketCounters`, `PacketVerdict`, `PacketRecord`, and `build_packet_record` out of `src/tui/` into an always-built `src/telemetry` module with `serde` derives so headless `nfqws2` (`--no-default-features`) and the TUI share identical packet inspection models.
- **Non-Intercept Timer Loop Callbacks (`src/timer`):** Added `run_no_intercept_callbacks` so `--intercept=0` invocations can safely run control commands and live profile swaps without borrowing conflicts.

## [1.0.1] - 2026-11-25

### Security

- **Symlink-Hardened Runtime File Handling:** Replaced path-following checks in `src/runtime/writable.rs` with `open(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` plus `fstat`/`fchown` and `O_NOFOLLOW` writability probing, added `O_NOFOLLOW` on PID file creation in `src/runtime/process.rs`, and added `SOCK_CLOEXEC` to raw/netlink sockets in `src/rawsend`.
- **Bounded Memory Caps (`conntrack`, `ipcache`, `gunzip`):** Added `DEFAULT_CTRACK_MAX_ENTRIES` (`65_536`) in `src/conntrack` and `DEFAULT_IPCACHE_MAX_ENTRIES` (`65_536`) with bounded `try_touch` eviction in `src/lists/ipcache.rs`, and enforced `DEFAULT_MAX_INFLATE_OUTPUT` (`64 MiB`) in `src/lua/gzip_inflate.rs`.

### Performance

- **Interface Name Caching & NFQUEUE Dispatch:** Checked `desync_fwmark` before resolving interface names in `src/intercepter/nfqueue.rs`, added a 5-second bounded interface name cache with zero-allocation borrowed pair lookups in `src/intercepter/ifname.rs`, and cut `ifname_resolve_lo` release latency from `146.8 ns/op` to `19.1 ns/op`.
- **Desync Dispatch & IPCache Hot Paths:** Stored interface names up to 16 bytes inline on the stack (`IfaceKey`) in `src/lists/ipcache.rs`, precomputed Lua action instance labels on `ProfileRuntime`, passed a single `boottime_now()` timestamp through packet dispatch, gated `client_label` formatting on `hostlist_auto_debug`, eliminated redundant `hostname` clones, and cached unmatched flow lookups (`profile_searched`) on `CtrackEntry` with `SIGHUP` reset support, cutting established and unmatched packet overhead by `46%` to `52%`.
- **`RawSender` Socket Option Cache & 4-Bit Shoup GHASH:** Cached applied `SO_MARK` and `SO_BINDTODEVICE` state per socket in `src/rawsend/sender.rs` (`rawsend_loopback_v4` `1346.1 -> 1036.6 ns/op`) and replaced bit-by-bit `GF(2^128)` multiplication in `src/crypto/aes_gcm.rs` with a compile-time 4-bit reduction table (`aes_gcm_crypt_680b` `11498.4 -> 7110.4 ns/op`).

### Changed

- **Cargo Manifest & Benchmark Harness:** Added `default-run = "nfqws2"` and a `[[bench]]` target (`benches/hotpath.rs`, `harness = false`) in `Cargo.toml` so `cargo bench` and bare `cargo run --release` work out of the box.

## [1.0.0] - 2026-11-25

### Added

- **Core Packet Engine & Raw Injection:** Added zero-dependency IPv4/IPv6/TCP/UDP/ICMP wire dissection, RFC 1071/pseudo-header checksum fixups, IP fragmentation, and packet reconstruction in `src/packet`, alongside Linux `SOCK_RAW` injection (`SO_MARK`, `SO_BINDTODEVICE`), source IP lookup, and interface enumeration in `src/rawsend`.
- **`nfqws2` Daemon & Runtime Lifecycle:** Added hardened Linux NFQUEUE interception (`4096` queue limit, `1 MiB` receive buffer, best-effort fail-open, persistent `SIOCGIFNAME` resolution, `fwmark` loop guard, and `poll()` loop) in `src/intercepter`, TOML configuration and `clap` CLI overrides in `src/config`, PID file/daemonize/privilege drop/`CAP_NET_RAW` + `CAP_NET_ADMIN` capability retention/`SIGINT` + `SIGTERM` + `SIGHUP` signal handling/`--writable` setup in `src/runtime`, `CLOCK_BOOTTIME` timers and `--intercept=0` runner in `src/timer`, and the `nfqws2` binary in `src/bin/nfqws2.rs`.
- **Stateful Conntrack, L7 Classifiers, Lists & Desync Engine:** Added bidirectional TCP/UDP connection tracking, continuous stream reassembly, and FIFO delayed-packet replay in `src/conntrack`; L7 detectors (HTTP, TLS, `tls_mod`, QUIC Initial decryption and defragmentation, MTProto, XMPP, DNS, WireGuard, DHT, Discord IP discovery, STUN, DTLS, BitTorrent, uTP-BT) and split position markers in `src/protocol`; plain and gzipped hostlists, autohostlist failure detection, disjoint CIDR IPsets, and TTL `ipcache` with DNS response learning in `src/lists`; and stateful profile routing, reassembly replay, and `SIGHUP` list reloading in `src/desync`.
- **Full `zapret2` LuaJIT API Parity:** Added vendored LuaJIT runtime bindings (`src/lua`) and pure-Rust SHA-224/256, HMAC, HKDF, AES-128/192/256 ECB/CTR/GCM (`src/crypto`), streaming RFC 1952/zlib/raw deflate over `flate2` `rust_backend`, and POSIX `stat`/calendar-time helpers, verified end-to-end against unmodified `zapret2/lua/{zapret-lib,zapret-antidpi,zapret-auto,zapret-obfs,zapret-pcap,zapret-tests}.lua`.
- **Companion CLI Binaries:** Added streaming IPv4/IPv6 CIDR aggregator `ip2net` (`src/tools/ip2net.rs`, `src/bin/ip2net.rs`) with anti-carpet-bombing smallest-subnet selection, and multi-threaded DNS resolver and wire query helper `mdig` (`src/tools/{mdig_backend,mdig_dns,mdig_resolver}.rs`, `src/bin/mdig.rs`) supporting `EAI_AGAIN` retries, transparent IP/CIDR filtering, `--stats`, `--log-resolved`/`--log-failed`, `--dns-make-query`, and `--dns-parse-query`.
