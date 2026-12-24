//! Operational health checks for `zapret-rs` dependencies, drivers, scripts, and daemon IPC.

/// Path resolution for `lua/` script directories.
use std::path::PathBuf;
/// Subprocess probe for `systemctl is-active` on Linux.
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

/// Lua script discovery and OS DNS preset/status types.
use crate::tools::{DnsPreset, DnsStatus, resolve_lua_scripts};
/// Contextual hint identifiers embedded directly on each Tab 5 component row.
use crate::tui::hints::HintId;
/// Control socket / loopback IPC auto-detection.
use crate::tui::run::remote::detect_control_socket;
/// Application state inspected during component status collection.
use crate::tui::state::AppState;
/// Live Tab 1 (`Strategy Scan`) and Tab 4 (`Speed Test`) summary rows reused from the report module.
use crate::tui::status::debug_report::{check_finder_summary, check_speed_summary};
/// Slow subprocess/FFI status probe bundle and runner.
use crate::tui::status::probe::{StatusProbeCache, probe_external_status};
/// Live daemon lifecycle state displayed in the Daemon & IPC row.
use crate::tui::types::RunStatus;

/// Three-state operational health level for a `zapret-rs` dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentHealth
{
    /// Component is present, loaded/reachable, and ready.
    Ok,
    /// Component is usable with caveats (e.g., missing HTTP/3 or manual `nft` mode).
    Warn,
    /// Component is missing, unprivileged, or misconfigured.
    Err,
}

/// One diagnostic row shown in Tab 5 (`Status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentCheck
{
    /// Short component label (`Privileges`, `Packet Driver`, `Lua Scripts`, etc.).
    pub name: &'static str,
    /// Contextual help topic shown when `[F1]` / `[h]` opens on this row.
    pub hint: HintId,
    /// Operational health level.
    pub health: ComponentHealth,
    /// Concise single-line status summary rendered in the table.
    pub summary: String,
    /// Extended diagnostic details or remediation instructions for the detail pane.
    pub detail: String,
}

/// Builds a placeholder [`ComponentCheck`] row shown while background status checks are running.
fn pending_check(name: &'static str, hint: HintId, detail: &str) -> ComponentCheck
{
    ComponentCheck {
        name,
        hint,
        health: ComponentHealth::Ok,
        summary: "Checking...".to_owned(),
        detail: detail.to_owned(),
    }
}

/// Collects live operational status across privileges, driver, Lua, `curl`, DNS, config, IPC, scan, and speed test,
/// reusing cached slow probe results when present or emitting lightweight placeholders when async refresh is active.
pub fn collect_component_statuses_with_cache(
    state: &AppState,
) -> (Vec<ComponentCheck>, Option<StatusProbeCache>)
{
    let next_dns_lbl = state
        .keybinds
        .status
        .next_dns
        .primary_label();
    let apply_dns_lbl = state
        .keybinds
        .status
        .apply_dns
        .primary_label();
    let mut produced = None;
    let (driver, curl, dns) = if let Some(cache) = &state
        .status
        .probe_cache
    {
        (
            cache
                .driver
                .clone(),
            cache
                .curl
                .clone(),
            build_dns_resolver_check_with_keys(
                &cache.dns,
                state
                    .status
                    .dns_preset,
                &next_dns_lbl,
                &apply_dns_lbl,
            ),
        )
    }
    else if state
        .status
        .refresh_pending
    {
        (
            pending_check(
                "Packet Driver",
                HintId::StatusDriver,
                "Checking WinDivert / nftables driver availability in background.",
            ),
            pending_check("Probe (curl)", HintId::StatusProbe, "Checking curl capabilities in background."),
            pending_check(
                "DNS Resolver",
                HintId::StatusDns,
                "Querying OS DNS/DoH configuration in background.",
            ),
        )
    }
    else
    {
        let fresh = probe_external_status(
            &state
                .status
                .exe_path,
            state
                .finder
                .no_nft,
        );
        let d = fresh
            .driver
            .clone();
        let c = fresh
            .curl
            .clone();
        let dns_row = build_dns_resolver_check_with_keys(
            &fresh.dns,
            state
                .status
                .dns_preset,
            &next_dns_lbl,
            &apply_dns_lbl,
        );
        produced = Some(fresh);
        (d, c, dns_row)
    };
    let win_svc_note = state
        .status
        .probe_cache
        .as_ref()
        .or(produced.as_ref())
        .and_then(|cache| {
            cache
                .win_svc_note
                .as_deref()
        });
    let checks = vec![
        check_privileges(state),
        driver,
        check_lua_scripts(state),
        curl,
        dns,
        check_config(state),
        check_daemon_ipc(state, win_svc_note),
        check_web_ui(state),
        check_finder_summary(state),
        check_speed_summary(state),
        crate::tui::finder::net::check_active_network(state),
    ];
    (checks, produced)
}

/// Collects live operational status across privileges, driver, Lua, `curl`, DNS, config, IPC, scan, and speed test.
pub fn collect_component_statuses(state: &AppState) -> Vec<ComponentCheck>
{
    collect_component_statuses_with_cache(state).0
}

/// Checks whether the embedded HTTP/SSE mobile/browser Web UI is running inside the TUI.
fn check_web_ui(state: &AppState) -> ComponentCheck
{
    let copy_lbl = state
        .keybinds
        .global
        .copy_web_passcode
        .primary_label();
    let web_lbl = state
        .keybinds
        .global
        .web_ui
        .primary_label();
    match &state.web_status
    {
        Some((url, passcode)) =>
        {
            let auth_desc = if passcode.starts_with("none")
            {
                "no passcode (localhost)"
            }
            else
            {
                "passcode active (hidden)"
            };
            ComponentCheck {
                name: "Web UI",
                hint: HintId::StatusWebUi,
                health: ComponentHealth::Ok,
                summary: format!("Listening at {url} ({auth_desc})"),
                detail: format!(
                    "Embedded mobile/browser Web UI is active at {url} ({auth_desc}). Press '{copy_lbl}' to copy passcode or '{web_lbl}' to stop it."
                ),
            }
        }
        None => ComponentCheck {
            name: "Web UI",
            hint: HintId::StatusWebUi,
            health: ComponentHealth::Warn,
            summary: format!("Stopped (press '{web_lbl}' to start)"),
            detail: format!(
                "Embedded Web UI is not running. Press '{web_lbl}' anywhere to expose LAN (0.0.0.0:8787) or localhost (127.0.0.1:8787)."
            ),
        },
    }
}

/// Formats the `"DNS Resolver"` [`ComponentCheck`] row from `st` and the currently selected `preset`.
pub fn build_dns_resolver_check(st: &DnsStatus, preset_val: DnsPreset) -> ComponentCheck
{
    build_dns_resolver_check_with_keys(st, preset_val, "n", "a")
}

/// Formats the `"DNS Resolver"` [`ComponentCheck`] row with dynamic keybind labels.
fn build_dns_resolver_check_with_keys(
    st: &DnsStatus,
    preset_val: DnsPreset,
    next_lbl: &str,
    apply_lbl: &str,
) -> ComponentCheck
{
    let preset = preset_val.label();
    if st
        .servers
        .is_empty()
    {
        return ComponentCheck {
            name: "DNS Resolver",
            hint: HintId::StatusDns,
            health: ComponentHealth::Warn,
            summary: format!("No DNS detected on {} (preset: {preset})", st.interface),
            detail: format!(
                "Could not detect configured DNS servers on {}. Press '{next_lbl}' to cycle presets and '{apply_lbl}' to apply {preset}.",
                st.interface
            ),
        };
    }
    let list = st
        .servers
        .join(", ");
    let enc_suffix = st
        .encryption
        .as_deref()
        .map_or_else(String::new, |e| format!(" | {e}"));
    ComponentCheck {
        name: "DNS Resolver",
        hint: HintId::StatusDns,
        health: ComponentHealth::Ok,
        summary: format!("{list} on {}{enc_suffix}", st.interface),
        detail: format!(
            "Active DNS on {}: {list}{enc_suffix}. Selected preset: {preset} (press '{next_lbl}' to cycle, '{apply_lbl}' to apply).",
            st.interface
        ),
    }
}

/// Checks OS packet-capture privileges (`Administrator` on Windows, `CAP_NET_ADMIN` / `uid` on Linux).
fn check_privileges(state: &AppState) -> ComponentCheck
{
    let caps_lbl = state
        .keybinds
        .global
        .caps_modal
        .primary_label();
    #[cfg(windows)]
    {
        if state
            .status
            .has_net_caps
        {
            ComponentCheck {
                name: "Privileges",
                hint: HintId::StatusPrivileges,
                health: ComponentHealth::Ok,
                summary: "Administrator (elevated)".to_owned(),
                detail: "Process token is elevated; WinDivert driver loading is permitted.".to_owned(),
            }
        }
        else
        {
            ComponentCheck {
                name: "Privileges",
                hint: HintId::StatusPrivileges,
                health: ComponentHealth::Err,
                summary: "Standard user (not elevated)".to_owned(),
                detail: format!(
                    "WinDivert requires Administrator privileges. Press '{caps_lbl}' to elevate via UAC, or register 'zapret-rs install --task' / '--service' for zero-UAC runs."
                ),
            }
        }
    }
    #[cfg(not(windows))]
    {
        if state
            .status
            .has_net_caps
        {
            ComponentCheck {
                name: "Privileges",
                hint: HintId::StatusPrivileges,
                health: ComponentHealth::Ok,
                summary: format!(
                    "UID {} | CAP_NET_ADMIN+RAW active",
                    state
                        .status
                        .uid
                ),
                detail: "Effective packet capture and raw-socket capabilities are active.".to_owned(),
            }
        }
        else
        {
            ComponentCheck {
                name: "Privileges",
                hint: HintId::StatusPrivileges,
                health: ComponentHealth::Err,
                summary: format!(
                    "UID {} | missing network caps",
                    state
                        .status
                        .uid
                ),
                detail: format!(
                    "Missing CAP_NET_ADMIN/CAP_NET_RAW. Press '{caps_lbl}' to grant via: sudo setcap cap_net_admin,cap_net_raw+ep {}",
                    state
                        .status
                        .exe_path
                ),
            }
        }
    }
}

/// Checks `zapret-lib.lua` and `zapret-antidpi.lua` resolution from the configured Lua directory.
fn check_lua_scripts(state: &AppState) -> ComponentCheck
{
    let lua_opt = if state
        .finder
        .lua_dir_input
        .trim()
        .is_empty()
    {
        None
    }
    else
    {
        Some(PathBuf::from(
            state
                .finder
                .lua_dir_input
                .trim(),
        ))
    };
    match resolve_lua_scripts(lua_opt.as_deref())
    {
        Ok(paths) =>
        {
            let dir = paths
                .first()
                .and_then(|p| p.parent())
                .map(|p| {
                    p.display()
                        .to_string()
                })
                .unwrap_or_else(|| ".".to_owned());
            ComponentCheck {
                name: "Lua Scripts",
                hint: HintId::StatusLua,
                health: ComponentHealth::Ok,
                summary: format!("{} script(s) in {dir}", paths.len()),
                detail: format!(
                    "Resolved Lua scripts: {}",
                    paths
                        .iter()
                        .map(|p| p
                            .display()
                            .to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            }
        }
        Err(err) => ComponentCheck {
            name: "Lua Scripts",
            hint: HintId::StatusLua,
            health: ComponentHealth::Err,
            summary: "Lua scripts missing".to_owned(),
            detail: err,
        },
    }
}

/// Checks the active `nfqws2.toml` parse status and profile count.
fn check_config(state: &AppState) -> ComponentCheck
{
    if state
        .config
        .active_toml
        .trim()
        .is_empty()
    {
        let reload_lbl = state
            .keybinds
            .config
            .reload
            .primary_label();
        return ComponentCheck {
            name: "Config",
            hint: HintId::StatusConfig,
            health: ComponentHealth::Warn,
            summary: format!(
                "No active config ({})",
                state
                    .finder
                    .output_path
            ),
            detail: format!(
                "No nfqws2.toml loaded yet. Run Strategy Finder or press '{reload_lbl}' on Tab 3 to load a file."
            ),
        };
    }
    if let Some(err) = &state
        .config
        .toml_error
    {
        return ComponentCheck {
            name: "Config",
            hint: HintId::StatusConfig,
            health: ComponentHealth::Err,
            summary: format!(
                "Invalid TOML ({})",
                state
                    .finder
                    .output_path
            ),
            detail: err.clone(),
        };
    }
    ComponentCheck {
        name: "Config",
        hint: HintId::StatusConfig,
        health: ComponentHealth::Ok,
        summary: format!(
            "Valid ({} profile(s))",
            state
                .config
                .parsed_profiles
                .len()
        ),
        detail: format!(
            "Active configuration at {} parsed cleanly.",
            state
                .finder
                .output_path
        ),
    }
}

/// Checks live daemon / control IPC reachability and `systemd` / Windows background runner state.
fn check_daemon_ipc(state: &AppState, win_svc_note: Option<&str>) -> ComponentCheck
{
    let detected = detect_control_socket(
        state
            .run
            .control_socket_override
            .as_deref(),
    );
    let base_summary = match &state
        .run
        .status
    {
        RunStatus::Running => "In-process engine running".to_owned(),
        RunStatus::Attached => "Attached to daemon IPC".to_owned(),
        RunStatus::Error(err) => format!("Error: {err}"),
        RunStatus::Stopped => match &detected
        {
            Some(sock) => format!("Daemon reachable at {}", sock.display()),
            None => "Idle (no active daemon IPC)".to_owned(),
        },
    };

    #[cfg(target_os = "linux")]
    let svc_note = match crate::runtime::resolve_trusted_system_bin("systemctl").and_then(|bin| {
        Command::new(bin)
            .args(["is-active", "zapret-rs.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
    })
    {
        Ok(out) =>
        {
            let s = String::from_utf8_lossy(&out.stdout)
                .trim()
                .to_owned();
            if s.is_empty() { "not installed".to_owned() } else { s }
        }
        Err(_) => "unavailable".to_owned(),
    };

    #[cfg(target_os = "linux")]
    let detail = format!(
        "Control endpoint: {}. systemd unit (zapret-rs.service): {svc_note}.",
        detected
            .as_ref()
            .map_or_else(
                || "none active".to_owned(),
                |p| p
                    .display()
                    .to_string()
            )
    );
    #[cfg(not(target_os = "linux"))]
    let detail = {
        let ep = detected
            .as_ref()
            .map_or_else(
                || "none active".to_owned(),
                |p| {
                    p.display()
                        .to_string()
                },
            );
        match win_svc_note
        {
            Some(note) => format!("Control IPC endpoint: {ep}. {note}."),
            None => format!("Control IPC endpoint: {ep}."),
        }
    };
    #[cfg(target_os = "linux")]
    let _ = win_svc_note;

    let health = match &state
        .run
        .status
    {
        RunStatus::Error(_) => ComponentHealth::Err,
        _ => ComponentHealth::Ok,
    };
    ComponentCheck {
        name: "Daemon & IPC",
        hint: HintId::StatusDaemonIpc,
        health,
        summary: base_summary,
        detail,
    }
}
