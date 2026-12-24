//! Active network targeting, 1 Hz UI status formatting, and `circular` TOML helpers for TUI tabs.

/// One-time mutex-guarded 1 Hz cache shared across TUI draws without repeating probes per frame.
use std::sync::{Mutex, OnceLock};
/// Monotonic UI clock used to gate live 1 Hz active-network refreshes cleanly.
use std::time::Instant;

/// Ratatui styling and span primitives for Tab 2 controller network line rendering.
use ratatui::style::Style;
/// Text line and span builders for Tab 2 controller network status output.
use ratatui::text::{Line, Span};

/// Canonical MAC address formatter for live `CurrentGateway` Tab 1 previews.
use crate::config::format_mac_address;
/// Live network discovery cache and probe resolving interface, Wi-Fi SSID, and gateway MAC.
use crate::rawsend::{NetworkIdentityCache, NetworkSnapshot, probe_active_network};
/// Strategy scanning report, circular cover builder, and per-network TOML rendering APIs.
use crate::tools::{ActiveNetworkTarget, NetworkScope};
/// Contextual hint identifier attached to the Tab 5 Active Network row.
use crate::tui::hints::HintId;
/// TUI state queried for attached daemon network summary and active color theme.
use crate::tui::state::AppState;
/// Tab 5 diagnostic row types returned by [`check_active_network`].
use crate::tui::status::check::{ComponentCheck, ComponentHealth};

/// Refreshes the shared 1 Hz UI [`NetworkIdentityCache`] and invokes `f` on the current [`NetworkSnapshot`].
fn with_cached_network_snapshot<R>(f: impl FnOnce(&NetworkSnapshot) -> R) -> R
{
    static CACHE: OnceLock<Mutex<NetworkIdentityCache>> = OnceLock::new();
    static EPOCH_ZERO: OnceLock<Instant> = OnceLock::new();
    let now_sec = i64::try_from(
        EPOCH_ZERO
            .get_or_init(Instant::now)
            .elapsed()
            .as_secs(),
    )
    .unwrap_or(i64::MAX);
    let lock = CACHE.get_or_init(|| Mutex::new(NetworkIdentityCache::default()));
    let mut guard = match lock.lock()
    {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.refresh_if_stale(now_sec);
    f(guard.snapshot())
}

/// Returns the cached 1 Hz active network summary (`"<ssid> via <iface> | gw <mac>"`), if available.
pub fn cached_active_network_summary() -> Option<String>
{
    with_cached_network_snapshot(NetworkSnapshot::display_summary)
}

/// Formats Tab 1's `Network Scope` label, appending the live detected SSID, interface, or MAC when present.
pub(crate) fn format_finder_network_scope_label(scope: NetworkScope) -> String
{
    let base = scope.label();
    if scope == NetworkScope::Global
    {
        return base.to_owned();
    }
    let live = with_cached_network_snapshot(|snap| {
        ActiveNetworkTarget::from_snapshot(scope, snap)
            .ok()
            .and_then(|t| {
                t.ssid
                    .or(t.iface)
                    .or_else(|| {
                        t.gateway_mac
                            .map(format_mac_address)
                    })
            })
    });
    match live
    {
        Some(detail) => format!("{base} ({detail})"),
        None => base.to_owned(),
    }
}

/// Returns a concise active network summary (`"<ssid> via <iface> | gw <mac>"`) or `"unavailable"`.
pub fn discover_active_network_label() -> String
{
    probe_active_network()
        .display_summary()
        .unwrap_or_else(|| "unavailable".to_owned())
}

/// Resolves the UI display summary (`(summary, from_remote_daemon)`) for Tab 2 and Tab 5.
pub(crate) fn active_network_display(state: &AppState) -> (Option<String>, bool)
{
    if let Some(remote) = state
        .run
        .remote_meta
        .as_ref()
        .and_then(|meta| {
            meta.active_network
                .as_ref()
        })
    {
        return (Some(remote.clone()), true);
    }
    (cached_active_network_summary(), false)
}

/// Formats the aligned Tab 2 `Active Network` controller card row.
pub(crate) fn active_network_controller_line(state: &AppState, key_style: Style) -> Line<'static>
{
    let t = &state.theme;
    let (summary, _) = active_network_display(state);
    let (text, col) = match summary
    {
        Some(label) => (label, t.info),
        None => ("unavailable (offline or unknown gateway)".to_owned(), t.muted),
    };
    Line::from(vec![
        Span::styled("Active Network: ", key_style),
        Span::styled(text, Style::default().fg(col)),
    ])
}

/// Builds the Tab 5 `Active Network` diagnostic row from attached daemon or local 1 Hz discovery.
pub(crate) fn check_active_network(state: &AppState) -> ComponentCheck
{
    let (summary_opt, from_daemon) = active_network_display(state);
    match summary_opt
    {
        Some(summary) =>
        {
            let source = if from_daemon { "attached daemon IPC" } else { "local 1 Hz discovery" };
            ComponentCheck {
                name: "Active Network",
                hint: HintId::StatusNetwork,
                health: ComponentHealth::Ok,
                summary: summary.clone(),
                detail: format!(
                    "Active network identity from {source}: {summary}. Matches per-profile filter_ssid, filter_iface, and filter_gateway rules."
                ),
            }
        }
        None => ComponentCheck {
            name: "Active Network",
            hint: HintId::StatusNetwork,
            health: ComponentHealth::Warn,
            summary: "unavailable".to_owned(),
            detail: "No active default-route interface, Wi-Fi SSID, or gateway MAC detected yet; global fallback profiles remain eligible."
                .to_owned(),
        },
    }
}

/// Resolves concrete active-network filter attributes for `scope` (`None` when [`NetworkScope::Global`]).
pub fn resolve_finder_network_target(scope: NetworkScope) -> Result<Option<ActiveNetworkTarget>, String>
{
    if scope == NetworkScope::Global
    {
        return Ok(None);
    }
    let snap = probe_active_network();
    ActiveNetworkTarget::from_snapshot(scope, &snap).map(Some)
}

/// Shared scan-report renderer applying optional `circular` failover and network scoping.
pub use crate::tools::render_scan_toml as render_finder_scan_toml;
