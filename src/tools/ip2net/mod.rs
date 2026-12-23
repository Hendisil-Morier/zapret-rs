//! IPv4/IPv6 single-address and CIDR subnet aggregator (`zapret2/ip2net`) and CLI runner.

/// Shared `ip2net` CLI runner (`run_ip2net_cli`).
pub mod cli;
/// Core IPv4/IPv6 prefix aggregation engine and config/error types.
pub mod core;

/// Re-exported `ip2net` CLI entry point.
pub use cli::run_ip2net_cli;
/// Re-exported `ip2net` aggregation engine, defaults, config, and error types.
pub use core::{
    DEFAULT_V4_DIV, DEFAULT_V4_MUL, DEFAULT_V4_ZCT_MAX, DEFAULT_V4_ZCT_MIN, DEFAULT_V6_THRESHOLD,
    DEFAULT_V6_ZCT_MAX, DEFAULT_V6_ZCT_MIN, Ip2NetConfig, Ip2NetError, Ip2NetFamily, parse_prefix_length,
    parse_v4_threshold, parse_v6_threshold, run_ip2net,
};
