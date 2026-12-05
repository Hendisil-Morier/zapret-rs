# Privilege Lifecycle, Platform Backends, Control IPC & Companion Tools

This document details Linux/Windows daemon startups, security hardening boundaries, Control Socket IPC, and companion utilities under `src/runtime/`, `src/control/`, and `src/tools/`.

## 1. Linux Daemon Startup & Privilege Transitions (`src/tools/daemon/linux.rs`, `src/runtime/`)

Linux execution strictly orders privileged initialization before dropping root or minimizing capabilities:

1. **Root/chroot setup & identity:** Applies `--chdir` (`apply_chdir`) and resolves target `--user`/`--uid` (`resolve_identity`, supporting `initgroups` + supplementary GIDs).
2. **Pre-validation:** Verifies readability of `--lua-init` files (`verify_lua_init_files`) and list files (`verify_list_files`) before allocating firewall rules or sockets so `--dry-run` exits cleanly with accurate errors.
3. **Firewall rules (`--nft`):** When `auto_nft` and `intercept` are enabled, `NftFirewallBackend` (`src/tools/strat/nft.rs`) installs an isolated temporary `zapret_strat_finder` `nftables` table covering deduplicated TCP/UDP port ranges (`collect_config_port_ranges`), returning an RAII `FirewallHandle` that cleans up rules on shutdown.
4. **Writable directory & PID guard (`--writable`, `--pidfile`):** `prepare_writable_dir` transfers ownership only for newly created leaf directories using `O_NOFOLLOW` symlink safety; `PidFileGuard` opens PID files without following symlinks and cleans them up on graceful exit (`SIGINT`/`SIGTERM`).
5. **Privilege drop & ambient capabilities (`src/runtime/caps.rs`, `src/runtime/privilege.rs`):** Retains `CAP_NET_ADMIN` + `CAP_NET_RAW` in effective/permitted/inheritable/ambient capability sets (`retain_net_capabilities_for`, supporting `systemd` `AmbientCapabilities`) while dropping EUID/EGID via `drop_privileges_for`. Under `NoNewPrivileges` (`has_no_new_privs`), `sudo` elevation wrappers are skipped automatically instead of failing on interactive prompts.
6. **Verified helper binaries (`src/runtime/trusted_bin.rs`):** External invocations (`nft`, `sudo`, `setcap`, `systemctl`) require resolved absolute paths in root-owned directories, rejecting relative traversal, unowned binaries, or writable binary modes. Explicitly supplied `nft` paths in untrusted directories are refused before execution.
7. **Live control & reload (`poll_signals_and_commands`):** `SIGHUP` calls `engine.reload_lists()`. Control-socket `reload_config` swaps validated profiles atomically, recalculates `--nft` queue ports, installs the updated table, and disarms the superseded `FirewallHandle` guard.

## 2. Shared Daemon Runtime & Windows WinDivert Lifecycle (`src/tools/daemon/common.rs`, `windows.rs`)

Platform runners share telemetry hub startup (`start_control_session_common`), no-intercept timer loops (`run_engine_no_intercept_loop`), bounded timer polling (`tick_engine_timers`), port collection (`collect_engine_port_ranges`), and traced/fast packet dispatch (`dispatch_daemon_packet`) via `src/tools/daemon/common.rs`.

On Windows, `run_daemon_windows` (`run_daemon_windows_with_ready`) compiles packet interception against dynamically loaded `WinDivert.dll`:

- **Safe DLL loading (`src/intercepter/windivert_ffi.rs`):** Restricts DLL lookup away from insecure CWD fallbacks and pins heap-allocated `OVERLAPPED` descriptors safely across `CancelIoEx` cancellations.
- **Filter rebinding on live reload:** Computes inclusive `(tcp_ranges, udp_ranges)` via `build_windivert_filter_ranges`. When `reload_config` adds or removes ports, `poll_windows_loop` flags `round_stop` cleanly so the outer loop tears down the active `WinDivertIntercepter` and reopens it with the updated WinDivert filter expression without terminating the daemon process.
- **Native Windows SCM Service & On-Demand UAC Elevation (`src/tools/daemon/win_service.rs`, `src/runtime/win_elevate.rs`):** `zapret-rs daemon --windows-service` hooks Win32 `StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW` (`SERVICE_CONTROL_STOP` and `SERVICE_CONTROL_SHUTDOWN` set `quit_flag()`) paired with `%ProgramData%\zapret-rs\control.sock`. Interactive unelevated TUI sessions check `Service -> Scheduled Task` first (`src/tui/daemon_launch.rs`), fall back to hidden `ShellExecuteExW` (`"runas"`) child daemons on Tab 2 `r`, and offer `ModalPurpose::GrantCaps` UAC elevation via `g`.

## 3. Control Socket IPC Protocol (`src/control/`)

`ControlServer` runs alongside the daemon over a local Unix domain socket (Linux, default `/run/zapret-rs/control.sock` or `$XDG_RUNTIME_DIR/zapret-rs/control.sock`, created via symlink-safe `prepare_control_socket_dir`) or cross-platform IPC transport:

- **Bounded framing (`src/control/codec.rs`):** Newline-delimited JSON messages are capped strictly at `MAX_CONTROL_LINE_BYTES = 64 KiB` (`encode_line` / `LineReader`, preserving partial frames across poll timeouts).
- **Mandatory version handshake (`CONTROL_PROTOCOL_VERSION = 1`):** Clients must send `{"op":"hello","version":1}` before issuing commands; mismatches return `ControlErrorCode::UnsupportedVersion` (`HandshakeRequired` if omitted). On Windows/non-Unix, `run_accept_loop` enforces `MAX_CONTROL_CLIENTS` and offloads 33-byte `verify_loopback_token` authentication onto the spawned client worker thread so slow peers cannot stall concurrent accepts.
- **Commands (`Request`):** `Hello`, `Status` (returns `DaemonStatus`: `version`, `pid`, `qnum`, `fwmark`, `intercept`, `profile_names`, `config_path`, `pass_sample_rate`, `CountersSnapshot`), `Subscribe` (streams periodic `counters` and sampled `packet` records with `pass_sample_rate` divisor), `Unsubscribe`, `ReloadLists`, `ReloadConfig { toml }`, and `Stop`.
- **Telemetry fanout (`TelemetryHub`):** Uses lock-free atomic `PacketCounters` (`total`, `passed`, `reassembled`, `modified`, `desynced`) and isolated per-client bounded channels (`fanout` drops lagging slow consumers without stalling NFQUEUE packet verdicts).

## 4. Strategy Finder, Web UI, Installer & CLI Utilities (`src/tools/`)

| Tool Module | Binary / Subcommand | Core Capabilities & Hardening Guards |
|---|---|---|
| `tools/strat/` | `scan` / `strat_finder` | Expands strategy catalog (`Quick`/`Standard`/`Force`), runs baseline + candidate probes with `--globoff` (`probe.rs` validates hostnames via `parse_clean_domain` blocking raw IPs/globs/localhost SSRF and returns `BlockedLocal` for loopback DNS sinkholes prior to spawning `curl`), shares worker `AppConfig` construction (`build_scan_base_config`), computes minimal multi-domain set cover (`select_minimal_cover`), renders `nfqws2.toml` (`render_nfqws2_toml_scoped`), and mutates hostlist/exclude entries (`parse_hostlist_entry` accepts both hostnames and bare IPs). |
| `tools/web/` | `web` & in-TUI `W` | Embedded zero-CDN HTTP/1.1 + SSE dashboard (`MAX_HTTP_WORKERS = 16`, `5s` client I/O timeout, cookie HMAC signing, Host/Origin/Sec-Fetch-Site/CSP DNS-rebinding checks even under `--no-auth`, `/api/login` rate limiting, `config_write_lock` serializing config/domain writes, HTTP `502` on rejected remote domain reloads, clean `WebScanJob` shutdown joins with atomic `stop_flag`, and `config_guard::validate_web_toml_paths` confining `POST /api/config` & `/api/domains` paths to the config directory). |
| `tools/installer.rs`, `installer_sys.rs`, `installer_win.rs` | `install` / `uninstall` | Exclusive `O_NOFOLLOW` binary staging (`zapret-rs` / Windows `zapret-rs.exe` + WinDivert DLL/driver), bundled Lua extraction (`lua_bundle::extract_bundled_lua`) into `<prefix>/share/zapret-rs/lua`, optional `nfqws2`/`strat_finder`/`ip2net`/`mdig` symlinks on Unix, `setcap cap_net_admin,cap_net_raw+ep`, `/etc/systemd/system/zapret-rs.service` generation, and Windows `--task` (`schtasks` `HighestAvailable` XML), `--service` (`sc.exe create` under `LocalSystem`), `--autostart`, and `WinDivert` driver cleanup. |
| `tools/ip2net.rs` | `ip2net` | Streaming IPv4/IPv6 CIDR subnet aggregator matching `zapret2/ip2net` (`DEFAULT_V4_MUL/DIV = 3/4`, `v4 zct 2..10`, `v6 zct 64..72`). |
| `tools/mdig/` | `mdig` | Multi-threaded DNS resolver with CIDR pass-through and `EAI_AGAIN` retry tracking; CLI runners share `parse_cli_or_exit` / `run_parsed_cli` in `src/tools/multicall.rs`. |
| `tools/dns.rs` | `dns` | Inspects and configures IPv4 and IPv6 OS DNS/DoH presets (`cloudflare`, `google`, `quad9`, `adguard`, `auto`) with `autoupgrade=yes` on Windows adapters. |
