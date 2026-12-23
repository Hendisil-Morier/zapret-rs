//! Companion CLI utilities and daemon/finder entry points (`nfqws2`, `ip2net`, `mdig`, `strat_finder`).

/// Daemon CLI dispatcher and Linux/Windows event-loop runtimes.
pub mod daemon;
/// Shared `config.toml` daemon override model and path helpers reused across TUI and headless runners.
pub mod daemon_overrides;
/// OS-level DNS and encrypted DNS (DoH/DoT) preset manager and CLI (`dns`).
pub mod dns;
/// Embedded and user-overlaid DNS/DoH preset catalog loader (`config/dns.toml`).
pub mod dns_catalog;
/// Self-installing CLI (`install` / `uninstall`) for binary, Lua scripts, caps, and systemd.
pub mod installer;
/// Linux capability-target lockdown, trusted `systemctl` runner, and sanitized systemd unit renderer.
pub mod installer_sys;
/// Windows WinDivert cleanup and Task Scheduler / service installer helpers.
pub mod installer_win;
/// IPv4/IPv6 single-address and CIDR subnet aggregator (`zapret2/ip2net`).
pub mod ip2net;
/// Shared `ip2net` CLI runner (`run_ip2net_cli`).
pub mod ip2net_cli;
/// Compile-time bundled Lua scripts and fallback extractor into user/system data paths.
pub mod lua_bundle;
/// Multi-threaded DNS resolver, RFC 1035 query/reply codec, and `mdig` CLI runner.
pub mod mdig;
/// BusyBox-style multicall dispatcher mapping `argv[0]` symlinks and subcommands to applets.
pub mod multicall;
/// Shared user home directory, tilde expansion, and XDG config/data path helpers.
pub mod paths;
/// Timed `curl` samples (connect, first byte, throughput) for before/after speed comparison.
pub mod speed_probe;
/// Strategy finder (`strat_finder`), firewall rule backends, TOML renderer, and merge helpers.
pub mod strat;
/// Embedded HTTP/1.1 + SSE remote web dashboard (`zapret-rs web`).
pub mod web;

/// Public API re-export for the shared `nfqws2` daemon CLI entry point.
pub use daemon::run_nfqws2_cli;
/// Public API re-exports for shared `config.toml` daemon override helpers.
pub use daemon_overrides::{
    DaemonAppOverrides, default_autohostlist_debug_path, read_app_autohostlist_debug,
};
/// Public API re-exports for OS DNS/DoH preset status, apply, catalog, and CLI runner.
pub use dns::{DnsPreset, DnsStatus, apply_dns_preset, apply_dns_spec, detect_dns_status, run_dns_cli};
/// Public API re-exports for embedded and user-overlaid DNS preset catalogs (`config/dns.toml`).
pub use dns_catalog::{DEFAULT_DNS_TOML, DnsCatalog, DnsPresetSpec};
/// Public API re-exports for `install` / `uninstall` CLI commands and systemd unit rendering.
pub use installer::{
    SYMLINK_NAMES, WINDOWS_DRIVER_ARTIFACTS, remove_windows_driver_artifacts, run_install_cli,
    run_uninstall_cli,
};
/// Public API re-exports for validated/sanitized systemd unit rendering.
pub use installer_sys::{render_systemd_service, try_render_systemd_service};
/// Public API re-exports for Windows driver parsing, Task Scheduler XML, and SCM `binPath=` helpers.
pub use installer_win::{
    ScServiceState, ScStartOutcome, WINDIVERT_SERVICE_NAMES, WINDOWS_TASK_NAME, parse_sc_query_state,
    parse_sc_start_result, parse_schtasks_query_exists, try_build_windows_service_binpath,
    try_render_windows_task_xml,
};
/// Runtime Windows Service / Scheduled Task query and launcher helpers used by TUI Tab 2/5.
#[cfg(windows)]
pub use installer_win::{
    is_windows_task_installed, query_windows_service_state, start_windows_service_detached,
    start_windows_task_detached,
};
/// Public API re-exports for `ip2net` configuration, validation, and streaming execution.
pub use ip2net::{
    Ip2NetConfig, Ip2NetError, Ip2NetFamily, parse_prefix_length, parse_v4_threshold, parse_v6_threshold,
    run_ip2net,
};
/// Public API re-export for the shared `ip2net` CLI entry point.
pub use ip2net_cli::run_ip2net_cli;
/// Public API re-exports for compile-time bundled Lua scripts, discovery, and XDG extraction.
pub use lua_bundle::{
    BUNDLED_LUA_SCRIPTS, default_user_lua_dir, detect_lua_dir, extract_bundled_lua,
    heal_missing_lua_init_entries, heal_missing_lua_init_toml, relocate_missing_lua_in_dir,
    resolve_lua_scripts,
};
/// Public API re-exports for `mdig` configuration, DNS codec, resolver, and CLI entry point.
pub use mdig::{
    DEFAULT_EAGAIN_ATTEMPTS, DEFAULT_EAGAIN_DELAY_MS, DEFAULT_MDIG_THREADS, DNS_CLASS_IN, DNS_TYPE_A,
    DNS_TYPE_AAAA, DnsResolver, LibcResolver, MAX_EAGAIN_ATTEMPTS, MAX_EAGAIN_DELAY_MS, MAX_MDIG_THREADS,
    MDIG_DNS_REPLY_MAX, MdigConfig, MdigConfigError, MdigDnsError, MdigFamily, MdigOutputs, ResolveError,
    beautify_invalid_domain, build_dns_query, build_dns_query_with_id, is_valid_domain, parse_dns_reply,
    read_and_parse_dns_reply, run_mdig_cli, run_mdig_resolver,
};
/// Public API re-exports for multicall applet resolution and headless CLI dispatch.
pub use multicall::{
    MulticallApplet, dispatch_headless_applet, resolve_argv0_applet, resolve_multicall,
    resolve_subcommand_applet,
};
/// Public API re-exports for timed speed samples and their fixed control target.
pub use speed_probe::{
    CONTROL_HOST, SpeedSample, SpeedTarget, control_target, domain_target, measure, parse_timing_lines,
};
/// Public API re-exports for `strat_finder` domain strategies, scan config, and runner entry points.
pub use strat::{
    ActiveNetworkTarget, CoveredProfile, DEFAULT_AUTOHOSTLIST_FILE, DEFAULT_CIRCULAR_MAX_STRATEGIES,
    DEFAULT_STRAT_QNUM, DomainManagerMode, DomainScope, DomainStrategies, InProcessWorkerHandle,
    InteractiveDefaults, InteractiveSelections, IpFamily, NetworkScope, PROBE_WRITE_OUT, ProbeBackend,
    ProbeOutcome, ProbeProtocol, ProbeRequest, ProfileTargetInfo, ProgressEvent, TargetedDomainEntry,
};
/// Public API re-exports for `strat_finder` firewall backends and probe execution.
pub use strat::{
    CurlProbeBackend, FirewallBackend, FirewallHandle, NftFirewallBackend, NftQueueGuard,
    STRAT_FINDER_NFT_TABLE, ScanConfig, ScanLevel, ScanReport, StratFinderCli, StrategyApplier,
    StrategyMatch, StrategySpec, TargetScanResult, TomlRenderOptions, UnsupportedFirewallBackend,
};
/// Public API re-exports for Windows WinDivert filter [`FirewallBackend`].
#[cfg(windows)]
pub use strat::{
    WinDivertFilterGuard, WinDivertFirewallBackend, build_windivert_filter, build_windivert_filter_ranges,
};
/// Public API re-exports for `strat_finder` TOML rendering, hostlist helpers, and cover selection.
pub use strat::{
    active_firewall_backend, build_catalog, build_nft_cleanup_cmd, build_scan_base_config,
    classify_curl_output, collect_config_port_ranges, collect_config_ports, configured_autohostlist_paths,
    default_output_config_path, detect_domain_manager_mode, domain_strategies_from_targets, expand_tilde,
    extract_exclude_domains, extract_hostlist_domains, extract_profile_targets, extract_strat_finder_args,
    extract_targeted_domains, format_resolve_arg, is_nft_perm_denied,
};
/// Public API re-exports for `strat_finder` CLI actions, ranking, and privilege helpers.
pub use strat::{
    is_spoof_redirect, merge_nfqws2_toml, mutate_exclude_domains_toml, mutate_hostlist_file,
    mutate_profile_domains_toml, mutate_sectioned_hostlist_file, normalize_domain, parse_clean_domain,
    prioritize_sticky, prompt_interactive_wizard, rank_matches, read_hostlist_lines, render_nfqws2_toml,
    render_nfqws2_toml_scoped, render_nfqws2_toml_with_options, render_scan_toml, run_scan, run_strat_finder,
    run_strat_finder_cli, select_circular_cover, select_minimal_cover, sudo_needs_password,
    write_config_nofollow,
};
/// Public API re-exports for the `zapret-rs web` HTTP/SSE remote dashboard.
pub use web::{
    DEFAULT_WEB_BIND, HttpMethod, HttpReadError, HttpRequest, MAX_BODY_BYTES, MAX_HEADER_BYTES,
    MAX_SSE_CLIENTS, SESSION_COOKIE_NAME, WebAuth, WebCli, WebConfig, WebIpcBridge, WebServerHandle,
    WebStatusSnapshot, read_http_request, run_web_cli, start_web_server, unix_now_secs, write_error,
    write_json, write_response,
};
