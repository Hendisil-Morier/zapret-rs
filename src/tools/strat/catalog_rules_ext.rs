//! Extended combo, `hostfakesplit`, `tcpseg`, and QUIC strategy rule expansion helpers.

/// Ordered parameter map and deduplication set used during catalog expansion.
use std::collections::{BTreeMap, HashSet};

/// Profile action, L7 payload, and packet-range types built into candidate strategies.
use crate::config::{DesyncAction, L7Payload, PacketRange};
/// Strategy domain enums and specification model populated during expansion.
use crate::tools::strat::catalog::{IpFamily, ProbeProtocol, ScanLevel, StrategySpec};
/// Compiled strategy rule tables and level-selection helper parsed from `config/strategies.toml`.
use crate::tools::strat::catalog_toml::{StrategyRulesCatalog, select_by_level};

/// Stateful helper accumulating deduplicated [`StrategySpec`] items for one `(proto, ipv)`.
pub(crate) struct CatalogBuilder
{
    /// Accumulated unique strategies.
    pub(crate) out: Vec<StrategySpec>,
    /// Seen strategy IDs preventing duplicate entries.
    seen: HashSet<String>,
    /// Protocol shared across emitted candidates.
    pub(crate) proto: ProbeProtocol,
    /// IP family shared across emitted candidates.
    pub(crate) ipv: IpFamily,
}

impl CatalogBuilder
{
    /// Creates an empty builder for `(proto, ipv)`.
    pub(crate) fn new(proto: ProbeProtocol, ipv: IpFamily) -> Self
    {
        Self { out: Vec::new(), seen: HashSet::new(), proto, ipv }
    }

    /// Registers one strategy candidate if its generated ID has not yet been emitted.
    pub(crate) fn add(&mut self, family: &'static str, weight: u32, suffix: &str, actions: Vec<DesyncAction>)
    {
        let id = format!(
            "{}:{}:{suffix}",
            self.proto
                .as_str(),
            self.ipv
                .as_str()
        );
        if self
            .seen
            .insert(id.clone())
        {
            self.out
                .push(StrategySpec { id, family, weight, proto: self.proto, ipv: self.ipv, actions });
        }
    }
}

/// Constructs an outgoing [`DesyncAction`] for `func` restricted to `payload` with `args`.
pub(crate) fn make_action(func: &str, payload: L7Payload, args: &[(&str, &str)]) -> DesyncAction
{
    let mut map = BTreeMap::new();
    for &(k, v) in args
    {
        map.insert(k.to_owned(), v.to_owned());
    }
    DesyncAction {
        func: func.to_owned(),
        payload_mask: if payload == L7Payload::All { 0 } else { payload.bit() },
        in_range: PacketRange::NEVER,
        out_range: PacketRange::ALWAYS,
        args: map,
    }
}

/// Constructs an action like [`make_action`] and merges colon-separated fooling tokens into `args`.
pub(crate) fn make_fooled_action(
    func: &str,
    payload: L7Payload,
    args: &[(&str, &str)],
    fooling: &str,
) -> DesyncAction
{
    let mut act = make_action(func, payload, args);
    for token in fooling.split(':')
    {
        let trimmed = token.trim();
        if trimmed.is_empty()
        {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
        {
            act.args
                .insert(k.to_owned(), v.to_owned());
        }
        else
        {
            act.args
                .insert(trimmed.to_owned(), String::new());
        }
    }
    act
}

/// Returns the list of TCP fooling strings expanded for `level` and `ipv` from `rules`.
pub(crate) fn tcp_foolings(rules: &StrategyRulesCatalog, level: ScanLevel, ipv: IpFamily) -> Vec<&str>
{
    let src = match level
    {
        ScanLevel::Quick =>
        {
            &rules
                .foolings
                .tcp_quick
        }
        ScanLevel::Standard | ScanLevel::Force =>
        {
            &rules
                .foolings
                .tcp_46
        }
    };
    let mut out: Vec<&str> = src
        .iter()
        .map(String::as_str)
        .collect();
    if ipv == IpFamily::V6
    {
        let ipv6_slice = if level == ScanLevel::Quick
            && rules
                .foolings
                .ipv6
                .len()
                >= 2
        {
            &rules
                .foolings
                .ipv6[..2]
        }
        else
        {
            &rules
                .foolings
                .ipv6
        };
        out.extend(
            ipv6_slice
                .iter()
                .map(String::as_str),
        );
    }
    out
}

/// Appends fakedsplit, fakeddisorder, hostfakesplit, tcpseg, and combined fake+split TCP strategies.
pub(crate) fn add_tcp_combo_strategies(b: &mut CatalogBuilder, rules: &StrategyRulesCatalog, level: ScanLevel)
{
    let (proto, ipv, payload, blob) = (
        b.proto,
        b.ipv,
        b.proto
            .l7_payload(),
        b.proto
            .default_fake_blob(),
    );
    if level != ScanLevel::Quick
    {
        let combo_foolings = if level == ScanLevel::Force
        {
            tcp_foolings(rules, level, ipv)
        }
        else
        {
            rules
                .foolings
                .combo_standard
                .iter()
                .map(String::as_str)
                .collect()
        };
        for fooling in &combo_foolings
        {
            b.add(
                "fakedsplit",
                60,
                &format!("fakedsplit:{fooling}"),
                vec![make_fooled_action("fakedsplit", payload, &[("pos", "midsld")], fooling)],
            );
            b.add(
                "fakeddisorder",
                62,
                &format!("fakeddisorder:{fooling}"),
                vec![make_fooled_action("fakeddisorder", payload, &[("pos", "midsld")], fooling)],
            );
            b.add(
                "hostfakesplit",
                64,
                &format!("hostfakesplit:{fooling}"),
                vec![make_fooled_action("hostfakesplit", payload, &[("midhost", "midsld")], fooling)],
            );
            b.add(
                "hostfakesplit",
                66,
                &format!("hostfakesplit:disorder:{fooling}"),
                vec![make_fooled_action(
                    "hostfakesplit",
                    payload,
                    &[("midhost", "midsld"), ("disorder_after", "")],
                    fooling,
                )],
            );
            if level == ScanLevel::Force
            {
                b.add(
                    "hostfakesplit",
                    67,
                    &format!("hostfakesplit:nofake1:{fooling}"),
                    vec![make_fooled_action(
                        "hostfakesplit",
                        payload,
                        &[("midhost", "midsld"), ("nofake1", "")],
                        fooling,
                    )],
                );
            }
        }
        b.add(
            "tcpseg",
            40,
            "tcpseg:seqovl=1",
            vec![
                make_action("tcpseg", payload, &[("pos", "0,-1"), ("seqovl", "1")]),
                make_action("drop", payload, &[]),
            ],
        );
    }
    if level == ScanLevel::Force
    {
        for rep in &rules
            .tcp
            .tcpseg_repeats_force
        {
            let pos = if proto == ProbeProtocol::Http { "0,method+2" } else { "0,1" };
            b.add(
                "tcpseg",
                42,
                &format!("tcpseg:rep={rep}"),
                vec![make_action("tcpseg", payload, &[("pos", pos), ("ip_id", "rnd"), ("repeats", rep)])],
            );
        }
        for fooling in &rules
            .foolings
            .combo_multi
        {
            let fk = make_fooled_action("fake", payload, &[("blob", blob)], fooling);
            b.add(
                "fake-multi",
                78,
                &format!("fake+multisplit:{fooling}"),
                vec![fk.clone(), make_action("multisplit", payload, &[("pos", "midsld")])],
            );
            b.add(
                "fake-multi",
                79,
                &format!("fake+hostfakesplit:{fooling}"),
                vec![
                    fk.clone(),
                    make_fooled_action("hostfakesplit", payload, &[("midhost", "midsld")], fooling),
                ],
            );
            b.add(
                "fake-multi",
                80,
                &format!("fake+multidisorder:{fooling}"),
                vec![fk, make_action("multidisorder", payload, &[("pos", "midsld")])],
            );
        }
    }
}

/// Appends QUIC/HTTP3 UDP `fake`, `udplen`, IPv6 extension headers, and `ipfrag` strategies (`90-quic.sh`).
pub(crate) fn add_quic_strategies(b: &mut CatalogBuilder, rules: &StrategyRulesCatalog, level: ScanLevel)
{
    let (p, blob) = (L7Payload::QuicInitial, ProbeProtocol::Http3.default_fake_blob());
    let quic = &rules.quic;
    for rep in select_by_level(level, &quic.repeats_quick, &quic.repeats_standard, &quic.repeats_force)
    {
        b.add(
            "quic",
            30,
            &format!("fake:rep={rep}"),
            vec![make_action("fake", p, &[("blob", blob), ("repeats", rep)])],
        );
    }
    for inc in select_by_level(level, &quic.udplen_quick, &quic.udplen_extended, &quic.udplen_extended)
    {
        let w = if inc == "64" { 35 } else { 44 };
        b.add("quic", w, &format!("udplen:inc={inc}"), vec![make_action("udplen", p, &[("increment", inc)])]);
    }
    if level == ScanLevel::Force
    {
        b.add(
            "quic",
            65,
            "udplen+fake:inc=64",
            vec![
                make_action("udplen", p, &[("increment", "64")]),
                make_action("fake", p, &[("blob", blob), ("repeats", "5")]),
            ],
        );
    }
    if b.ipv == IpFamily::V6
    {
        for fool in &rules
            .foolings
            .quic_ipv6
        {
            b.add(
                "quic",
                40,
                &format!("send:{fool}"),
                vec![make_fooled_action("send", p, &[], fool), make_action("drop", p, &[])],
            );
        }
    }
    for pos in select_by_level(level, &quic.ipfrag_quick, &quic.ipfrag_extended, &quic.ipfrag_extended)
    {
        let send = make_action("send", p, &[("ipfrag", ""), ("ipfrag_pos_udp", pos)]);
        let drop = make_action("drop", p, &[]);
        b.add("quic", 55, &format!("ipfrag:{pos}"), vec![send.clone(), drop.clone()]);
        if level != ScanLevel::Quick
        {
            b.add(
                "quic",
                70,
                &format!("fake+ipfrag:{pos}"),
                vec![make_action("fake", p, &[("blob", blob), ("repeats", "1")]), send, drop],
            );
        }
    }
}
