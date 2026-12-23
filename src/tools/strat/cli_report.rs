//! JSON and human-readable CLI output formatters for `strat_finder` [`ScanReport`] summaries.

/// Typed JSON serialization eliminating hand-formatted quotes and commas.
use serde::Serialize;

/// Scan summary types serialized to `--json` or stdout tables.
use crate::tools::strat::runner::ScanReport;

/// Serializable view of one scanned target entry emitted by `--json`.
#[derive(Serialize)]
struct TargetJson<'a>
{
    /// Target domain name.
    domain: &'a str,
    /// Protocol identifier string.
    proto: &'a str,
    /// IP family string.
    ipv: &'a str,
    /// Human-readable baseline probe summary.
    baseline: String,
    /// Whether the target was reachable directly and skipped.
    skipped_unblocked: bool,
    /// Number of candidate strategies tested.
    tested: usize,
    /// Number of working strategies observed.
    matches: usize,
    /// Best strategy ID, when at least one worked.
    best: Option<&'a str>,
}

/// Serializable view of one minimal-cover profile entry emitted by `--json`.
#[derive(Serialize)]
struct CoverJson<'a>
{
    /// Strategy identifier string.
    strategy: &'a str,
    /// Strategy complexity weight.
    weight: u32,
    /// Average observed round-trip latency in milliseconds.
    avg_latency_ms: u64,
    /// Domains covered by this profile.
    domains: &'a [String],
}

/// Serializable top-level JSON report emitted by `--json`.
#[derive(Serialize)]
struct ReportJson<'a>
{
    /// Whether the scan stopped early due to interruption.
    interrupted: bool,
    /// Per-target scan outcomes.
    targets: Vec<TargetJson<'a>>,
    /// Selected minimal profile cover.
    cover: Vec<CoverJson<'a>>,
}

/// Formats `report` as pretty JSON printed to stdout when `--json` is set.
pub fn format_report_json(report: &ScanReport) -> String
{
    let payload = ReportJson {
        interrupted: report.interrupted,
        targets: report
            .targets
            .iter()
            .map(|t| TargetJson {
                domain: &t.domain,
                proto: t
                    .proto
                    .as_str(),
                ipv: t.ipv.as_str(),
                baseline: t
                    .baseline
                    .summary(),
                skipped_unblocked: t.skipped_unblocked,
                tested: t.tested_count,
                matches: t.matches.len(),
                best: t
                    .matches
                    .first()
                    .map(|m| {
                        m.strategy
                            .id
                            .as_str()
                    }),
            })
            .collect(),
        cover: report
            .cover
            .iter()
            .map(|c| CoverJson {
                strategy: &c.strategy.id,
                weight: c
                    .strategy
                    .weight,
                avg_latency_ms: c.avg_latency_ms,
                domains: &c.domains,
            })
            .collect(),
    };
    let mut json = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
    json.push('\n');
    json
}

/// Prints a concise human-readable scan summary to stdout.
pub fn print_report_summary(report: &ScanReport)
{
    println!("\n=== strat_finder summary ===");
    if report.interrupted
    {
        println!("Note: scan interrupted early; showing partial results.");
    }
    for t in &report.targets
    {
        if t.skipped_unblocked
        {
            println!(
                "- {} ({}/{}): reachable directly [{}]",
                t.domain,
                t.proto,
                t.ipv,
                t.baseline
                    .summary()
            );
        }
        else if let Some(best) = t
            .matches
            .first()
        {
            println!(
                "- {} ({}/{}): {} working (best: {}, {} ms; tested {})",
                t.domain,
                t.proto,
                t.ipv,
                t.matches.len(),
                best.strategy
                    .id,
                best.latency_ms,
                t.tested_count
            );
        }
        else
        {
            println!(
                "- {} ({}/{}): no working strategy found (baseline: {}; tested {})",
                t.domain,
                t.proto,
                t.ipv,
                t.baseline
                    .summary(),
                t.tested_count
            );
        }
    }
    if !report
        .cover
        .is_empty()
    {
        println!(
            "\nSelected minimal profile set ({}):",
            report
                .cover
                .len()
        );
        for c in &report.cover
        {
            println!(
                "  * {} (weight {}, avg {} ms) -> {}",
                c.strategy.id,
                c.strategy
                    .weight,
                c.avg_latency_ms,
                c.domains
                    .join(", ")
            );
        }
    }
}
