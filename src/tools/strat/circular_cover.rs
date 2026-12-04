//! Multi-strategy `circular` failover profile construction for generated `nfqws2.toml` configs.

/// Ordered key-value action parameter map copied into tagged `strategy=N` actions.
use std::collections::BTreeMap;

/// Action and packet-range types injected when wrapping failover strategies with `circular`.
use crate::config::{DesyncAction, PacketRange};
/// Strategy spec types built into consolidated failover profiles.
use crate::tools::strat::catalog::StrategySpec;
/// Bucket grouping, candidate collection, and minimal cover helpers shared with `toml.rs`.
use crate::tools::strat::toml::{
    CoveredProfile, DomainStrategies, collect_bucket_candidates, runtime_bucket_key, select_minimal_cover,
    strategy_runtime_key,
};

/// Default maximum strategies packed into one `circular` failover profile (`strategy=1..=3`).
pub const DEFAULT_CIRCULAR_MAX_STRATEGIES: usize = 3;

/// Selects minimal cover profiles and promotes buckets with backup passing strategies into `circular` failover chains.
///
/// For each minimal cover profile, preserves the lowest-weight/latency winner as `strategy=1` and appends up to
/// `max_strategies.saturating_sub(1)` backup passing strategies covering the exact same `domains` (preferring distinct
/// strategy families first). Groups with only one passing strategy remain clean single-strategy profiles.
pub fn select_circular_cover(results: &[DomainStrategies], max_strategies: usize) -> Vec<CoveredProfile>
{
    let base = select_minimal_cover(results);
    let max_n = max_strategies.max(1);
    if max_n == 1
    {
        return base;
    }

    let bucket_candidates = collect_bucket_candidates(results);
    base.into_iter()
        .map(|mut covered| {
            let bucket_key = (
                runtime_bucket_key(
                    covered
                        .strategy
                        .proto,
                ),
                covered
                    .strategy
                    .ipv,
            );
            let Some(candidates) = bucket_candidates.get(&bucket_key)
            else
            {
                return covered;
            };

            let primary_key = strategy_runtime_key(&covered.strategy).to_owned();
            let mut alternatives: Vec<(u32, u64, &str, &StrategySpec)> = candidates
                .iter()
                .filter(|(key, _)| *key != &primary_key)
                .filter_map(|(key, (spec, dom_map))| {
                    let mut lat_sum = 0u64;
                    for dom in &covered.domains
                    {
                        let lat = dom_map.get(dom)?;
                        lat_sum = lat_sum.saturating_add(*lat);
                    }
                    let count = (covered
                        .domains
                        .len() as u64)
                        .max(1);
                    Some((spec.weight, lat_sum / count, key.as_str(), spec))
                })
                .collect();
            alternatives.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));

            let mut selected: Vec<StrategySpec> = vec![
                covered
                    .strategy
                    .clone(),
            ];
            for &(_, _, _, spec) in &alternatives
            {
                if selected.len() >= max_n
                {
                    break;
                }
                if selected
                    .iter()
                    .all(|s| s.family != spec.family)
                {
                    selected.push(spec.clone());
                }
            }
            for &(_, _, key, spec) in &alternatives
            {
                if selected.len() >= max_n
                {
                    break;
                }
                if selected
                    .iter()
                    .all(|s| strategy_runtime_key(s) != key)
                {
                    selected.push(spec.clone());
                }
            }

            if selected.len() > 1
            {
                covered
                    .strategy
                    .actions = wrap_circular_actions(&selected);
                covered
                    .strategy
                    .id = format!(
                    "{}~circular+{}",
                    covered
                        .strategy
                        .id,
                    selected.len() - 1
                );
            }
            covered
        })
        .collect()
}

/// Prepends `circular` orchestrator action (`fails=3`, `cooldown=60`) and tags each strategy's actions with `strategy=1..=N`.
fn wrap_circular_actions(strategies: &[StrategySpec]) -> Vec<DesyncAction>
{
    let mut circ_args = BTreeMap::new();
    circ_args.insert("fails".to_owned(), "3".to_owned());
    circ_args.insert("cooldown".to_owned(), "60".to_owned());

    let mut actions = vec![DesyncAction {
        func: "circular".to_owned(),
        payload_mask: 0,
        in_range: PacketRange::ALWAYS,
        out_range: PacketRange::ALWAYS,
        args: circ_args,
    }];
    for (idx, strat) in strategies
        .iter()
        .enumerate()
    {
        let tag = (idx + 1).to_string();
        for act in &strat.actions
        {
            let mut tagged = act.clone();
            tagged
                .args
                .insert("strategy".to_owned(), tag.clone());
            actions.push(tagged);
        }
    }
    actions
}
