//! Shared scan-result to `nfqws2.toml` rendering used by the TUI Finder and the Web UI scan worker.

/// Strategy scan report, `circular` cover builder, and per-network TOML rendering APIs.
use crate::tools::strat::{
    ActiveNetworkTarget, DEFAULT_CIRCULAR_MAX_STRATEGIES, DomainScope, ScanReport, TomlRenderOptions,
    domain_strategies_from_targets, render_nfqws2_toml_with_options, select_circular_cover,
};

/// Renders `report` into `nfqws2.toml`, optionally bundling backup strategies into `circular` chains
/// and tagging every profile with the `filter_ssid` / `filter_iface` / `filter_gateway` of `net_target`.
///
/// Returns an empty string when the scan produced no covering profiles. When `circular` is requested but
/// no domain has a backup strategy, the plain minimal cover is rendered instead.
pub fn render_scan_toml(
    report: &ScanReport,
    opts: &TomlRenderOptions,
    circular: bool,
    domain_scope: DomainScope,
    net_target: Option<&ActiveNetworkTarget>,
) -> String
{
    if report
        .cover
        .is_empty()
    {
        return String::new();
    }
    let circular_cover;
    let selected = if circular
    {
        let strategies = domain_strategies_from_targets(&report.targets);
        circular_cover = select_circular_cover(&strategies, DEFAULT_CIRCULAR_MAX_STRATEGIES);
        if circular_cover.is_empty() { &report.cover } else { &circular_cover }
    }
    else
    {
        &report.cover
    };
    render_nfqws2_toml_with_options(selected, opts, domain_scope, net_target)
}
