//! Deserialization and compile-time caching for `config/strategies.toml` catalog tables.

/// Key-value action arguments defined declaratively for HTTP basic rules.
use std::collections::BTreeMap;
/// One-time lazy initialization cache for compiled strategy rules.
use std::sync::OnceLock;

/// Serde deserialization for `config/strategies.toml` rule tables.
use serde::Deserialize;

/// Scan depth selector used to index quick, standard, and force sweep lists.
use crate::tools::strat::catalog::ScanLevel;

/// Built-in `strat_finder` candidate catalog compiled from `config/strategies.toml`.
pub const DEFAULT_STRATEGIES_TOML: &str = include_str!("../../../config/strategies.toml");

/// Fooling sequences shared across TCP and QUIC strategy expansions.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FoolingCatalog
{
    /// TCP fooling tokens shared by IPv4 and IPv6 (`FOOLINGS46_TCP`).
    pub tcp_46: Vec<String>,
    /// Compact high-yield TCP fooling subset used in [`ScanLevel::Quick`].
    pub tcp_quick: Vec<String>,
    /// Additional IPv6 extension-header foolings (`FOOLINGS6_TCP`).
    pub ipv6: Vec<String>,
    /// Foolings used by fakedsplit/fakeddisorder/hostfakesplit in [`ScanLevel::Standard`].
    pub combo_standard: Vec<String>,
    /// Foolings used by combined `fake+multisplit` and `fake+multidisorder` in [`ScanLevel::Force`].
    pub combo_multi: Vec<String>,
    /// IPv6 extension-header foolings evaluated for QUIC in IPv6 scans.
    pub quic_ipv6: Vec<String>,
}

/// One declarative plaintext HTTP basic strategy entry (`[[http_basic]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpBasicRule
{
    /// Strategy suffix emitted in `{proto}:{ipv}:{suffix}`.
    pub suffix: String,
    /// Relative complexity ranking weight.
    pub weight: u32,
    /// Lua desync action callback name (e.g. `"http_hostcase"`).
    pub func: String,
    /// Optional parameter map passed verbatim to the Lua desync function.
    #[serde(default)]
    pub args: BTreeMap<String, String>,
}

/// Split, seqovl, TTL, auto-TTL, and repeat rule tables for TCP strategies (`[tcp]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpRuleTables
{
    /// Split position for HTTP `seqovl` strategies.
    pub http_seqovl_pos: String,
    /// Split position for TLS `seqovl` strategies.
    pub tls_seqovl_pos: String,
    /// Split positions paired with `wssize` in TLS 1.2 scans.
    pub wssize_positions: Vec<String>,
    /// TCP window scale factor parameter passed to `wssize`.
    pub wssize_scale: String,
    /// HTTP split positions for [`ScanLevel::Quick`].
    pub split_http_quick: Vec<String>,
    /// HTTP split positions for [`ScanLevel::Standard`] and [`ScanLevel::Force`].
    pub split_http_extended: Vec<String>,
    /// TLS split positions for [`ScanLevel::Quick`].
    pub split_tls_quick: Vec<String>,
    /// TLS split positions for [`ScanLevel::Standard`].
    pub split_tls_standard: Vec<String>,
    /// TLS split positions for [`ScanLevel::Force`].
    pub split_tls_force: Vec<String>,
    /// Fixed TTL candidates for [`ScanLevel::Quick`].
    pub ttl_quick: Vec<u8>,
    /// Fixed TTL candidates for [`ScanLevel::Standard`].
    pub ttl_standard: Vec<u8>,
    /// Fixed TTL candidates for [`ScanLevel::Force`].
    pub ttl_force: Vec<u8>,
    /// Auto-TTL delta candidates for [`ScanLevel::Quick`].
    pub autottl_quick: Vec<u8>,
    /// Auto-TTL delta candidates for [`ScanLevel::Standard`].
    pub autottl_standard: Vec<u8>,
    /// Auto-TTL delta candidates for [`ScanLevel::Force`].
    pub autottl_force: Vec<u8>,
    /// Segment repeat counts swept for `tcpseg` in [`ScanLevel::Force`].
    pub tcpseg_repeats_force: Vec<String>,
}

/// Repeat and IP-fragmentation tables for QUIC/HTTP3 strategies (`[quic]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicRuleTables
{
    /// `fake` repeat counts for [`ScanLevel::Quick`].
    pub repeats_quick: Vec<String>,
    /// `fake` repeat counts for [`ScanLevel::Standard`].
    pub repeats_standard: Vec<String>,
    /// `fake` repeat counts for [`ScanLevel::Force`].
    pub repeats_force: Vec<String>,
    /// `ipfrag_pos_udp` offsets for [`ScanLevel::Quick`].
    pub ipfrag_quick: Vec<String>,
    /// `ipfrag_pos_udp` offsets for [`ScanLevel::Standard`] and [`ScanLevel::Force`].
    pub ipfrag_extended: Vec<String>,
    /// UDP payload length increments for [`ScanLevel::Quick`].
    pub udplen_quick: Vec<String>,
    /// UDP payload length increments for [`ScanLevel::Standard`] and [`ScanLevel::Force`].
    pub udplen_extended: Vec<String>,
}

/// Complete strategy catalog schema parsed from `config/strategies.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyRulesCatalog
{
    /// Shared fooling token sets.
    pub foolings: FoolingCatalog,
    /// Declarative HTTP header/EOL strategies (`[[http_basic]]`).
    pub http_basic: Vec<HttpBasicRule>,
    /// TCP split, fake, TTL, and `tcpseg` sweep tables.
    pub tcp: TcpRuleTables,
    /// QUIC UDP fake/ipfrag sweep tables.
    pub quic: QuicRuleTables,
}

impl StrategyRulesCatalog
{
    /// Parses and validates a `strategies.toml` catalog string.
    pub fn parse_str(toml_str: &str) -> Result<Self, String>
    {
        let parsed: Self =
            toml::from_str(toml_str).map_err(|err| format!("invalid strategies.toml: {err}"))?;
        if parsed
            .foolings
            .tcp_quick
            .is_empty()
            || parsed
                .tcp
                .split_tls_quick
                .is_empty()
            || parsed
                .quic
                .repeats_quick
                .is_empty()
        {
            return Err("strategies.toml must define non-empty quick candidate lists".to_owned());
        }
        Ok(parsed)
    }

    /// Returns the compiled-in default strategy rules catalog backed by `config/strategies.toml`.
    pub fn embedded() -> &'static Self
    {
        static RULES: OnceLock<StrategyRulesCatalog> = OnceLock::new();
        RULES.get_or_init(|| {
            Self::parse_str(DEFAULT_STRATEGIES_TOML).unwrap_or_else(|_| Self::minimal_fallback())
        })
    }

    /// Safe non-panicking fallback catalog used only if embedded `config/strategies.toml` failed parsing.
    fn minimal_fallback() -> Self
    {
        Self {
            foolings: FoolingCatalog {
                tcp_46: vec!["badsum".to_owned()],
                tcp_quick: vec!["badsum".to_owned()],
                ipv6: vec!["ip6_hopbyhop".to_owned()],
                combo_standard: vec!["badsum".to_owned()],
                combo_multi: vec!["badsum".to_owned()],
                quic_ipv6: vec!["ip6_hopbyhop".to_owned()],
            },
            http_basic: vec![HttpBasicRule {
                suffix: "http_hostcase".to_owned(),
                weight: 10,
                func: "http_hostcase".to_owned(),
                args: BTreeMap::new(),
            }],
            tcp: TcpRuleTables {
                http_seqovl_pos: "method+2".to_owned(),
                tls_seqovl_pos: "10,midsld".to_owned(),
                wssize_positions: vec!["1".to_owned()],
                wssize_scale: "6".to_owned(),
                split_http_quick: vec!["method+2".to_owned()],
                split_http_extended: vec!["method+2".to_owned()],
                split_tls_quick: vec!["1".to_owned()],
                split_tls_standard: vec!["1".to_owned()],
                split_tls_force: vec!["1".to_owned()],
                ttl_quick: vec![3],
                ttl_standard: vec![2],
                ttl_force: vec![1],
                autottl_quick: vec![2],
                autottl_standard: vec![1],
                autottl_force: vec![1],
                tcpseg_repeats_force: vec!["1".to_owned()],
            },
            quic: QuicRuleTables {
                repeats_quick: vec!["1".to_owned()],
                repeats_standard: vec!["1".to_owned()],
                repeats_force: vec!["1".to_owned()],
                ipfrag_quick: vec!["8".to_owned()],
                ipfrag_extended: vec!["8".to_owned()],
                udplen_quick: vec!["64".to_owned()],
                udplen_extended: vec!["64".to_owned()],
            },
        }
    }
}

/// Selects the slice matching `level` (`Quick`, `Standard`, or `Force`).
pub(crate) fn select_by_level<'a, T>(
    level: ScanLevel,
    quick: &'a [T],
    std: &'a [T],
    force: &'a [T],
) -> &'a [T]
{
    match level
    {
        ScanLevel::Quick => quick,
        ScanLevel::Standard => std,
        ScanLevel::Force => force,
    }
}
