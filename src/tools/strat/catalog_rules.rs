//! Strategy catalog expansion helpers backed by compiled `config/strategies.toml` rule tables.

/// Profile action, L7 payload, and packet-range types built into candidate strategies.
use crate::config::{DesyncAction, L7Payload, PacketPos, PacketPosMode, PacketRange};
/// Strategy domain enums and specification model populated during expansion.
use crate::tools::strat::catalog::{IpFamily, ProbeProtocol, ScanLevel, StrategySpec};
/// Extended combo, `hostfakesplit`, `tcpseg`, and QUIC strategy builders plus action constructors.
use crate::tools::strat::catalog_rules_ext::{
    CatalogBuilder, add_quic_strategies, add_tcp_combo_strategies, make_action, make_fooled_action,
    tcp_foolings,
};
/// Compiled strategy rule tables and level-selection helper parsed from `config/strategies.toml`.
use crate::tools::strat::catalog_toml::{StrategyRulesCatalog, select_by_level};

/// Appends HTTP-specific basic header-case and EOL strategies from `rules.http_basic`.
fn add_http_basic(b: &mut CatalogBuilder, rules: &StrategyRulesCatalog)
{
    let p = L7Payload::HttpReq;
    for entry in &rules.http_basic
    {
        b.add(
            "basic",
            entry.weight,
            &entry.suffix,
            vec![DesyncAction {
                func: entry
                    .func
                    .clone(),
                payload_mask: p.bit(),
                in_range: PacketRange::NEVER,
                out_range: PacketRange::ALWAYS,
                args: entry
                    .args
                    .clone(),
            }],
        );
    }
}

/// Appends TCP split, disorder, `tls_rec_split`, `seqovl`, OOB, and `syndata` strategies.
fn add_tcp_split_strategies(b: &mut CatalogBuilder, rules: &StrategyRulesCatalog, level: ScanLevel)
{
    let (proto, payload, blob) = (
        b.proto,
        b.proto
            .l7_payload(),
        b.proto
            .default_fake_blob(),
    );
    let tcp = &rules.tcp;
    let split_positions: &[String] = match proto
    {
        ProbeProtocol::Http =>
        {
            select_by_level(level, &tcp.split_http_quick, &tcp.split_http_extended, &tcp.split_http_extended)
        }
        _ => select_by_level(level, &tcp.split_tls_quick, &tcp.split_tls_standard, &tcp.split_tls_force),
    };
    for pos in split_positions
    {
        b.add(
            "multisplit",
            20,
            &format!("multisplit:{pos}"),
            vec![make_action("multisplit", payload, &[("pos", pos)])],
        );
        b.add(
            "multidisorder",
            25,
            &format!("multidisorder:{pos}"),
            vec![make_action("multidisorder", payload, &[("pos", pos)])],
        );
    }
    if proto != ProbeProtocol::Http
    {
        let mut rec = make_action("tls_rec_split", L7Payload::All, &[("pos", "midsld")]);
        rec.in_range = PacketRange {
            from: PacketPos::ALWAYS,
            to: PacketPos { mode: PacketPosMode::RelSeq, pos: 1 },
            upper_cutoff: false,
        };
        b.add("tls_rec_split", 34, "tls_rec_split:midsld", vec![rec.clone()]);
        if level != ScanLevel::Quick
        {
            let mut dis_rec =
                make_action("tls_rec_split", L7Payload::All, &[("pos", "midsld"), ("disorder", "")]);
            dis_rec.in_range = rec.in_range;
            b.add("tls_rec_split", 37, "tls_rec_split:disorder", vec![dis_rec]);
        }
    }
    if proto == ProbeProtocol::Tls12 && level != ScanLevel::Quick
    {
        let ws = make_action("wssize", L7Payload::All, &[("wsize", "1"), ("scale", &tcp.wssize_scale)]);
        for pos in &tcp.wssize_positions
        {
            b.add(
                "multisplit",
                32,
                &format!("wssize+multisplit:{pos}"),
                vec![ws.clone(), make_action("multisplit", payload, &[("pos", pos)])],
            );
        }
    }
    let seqovl_pos = if proto == ProbeProtocol::Http { &tcp.http_seqovl_pos } else { &tcp.tls_seqovl_pos };
    b.add(
        "seqovl",
        35,
        "multisplit:seqovl=1",
        vec![make_action("multisplit", payload, &[("pos", seqovl_pos), ("seqovl", "1")])],
    );
    if level != ScanLevel::Quick
    {
        let pat_len = format!("#{blob}");
        b.add(
            "seqovl",
            38,
            "multisplit:seqovl_pat",
            vec![make_action(
                "multisplit",
                payload,
                &[("pos", seqovl_pos), ("seqovl", &pat_len), ("seqovl_pattern", blob)],
            )],
        );
        let mut oob = make_action("oob", L7Payload::All, &[("urp", "midsld")]);
        oob.in_range = PacketRange {
            from: PacketPos::ALWAYS,
            to: PacketPos { mode: PacketPosMode::RelSeq, pos: 1 },
            upper_cutoff: false,
        };
        b.add("oob", 36, "oob:midsld", vec![oob]);
        if proto != ProbeProtocol::Http
        {
            let out_d1 = PacketRange {
                from: PacketPos::ALWAYS,
                to: PacketPos { mode: PacketPosMode::DataPacketNum, pos: 1 },
                upper_cutoff: false,
            };
            let mut syn = make_action("syndata", L7Payload::All, &[("blob", blob)]);
            syn.out_range = out_d1;
            b.add("syndata", 65, "syndata", vec![syn]);
            let mut syn_mod =
                make_action("syndata", L7Payload::All, &[("blob", blob), ("tls_mod", "rnd,dupsid,rndsni")]);
            syn_mod.out_range = out_d1;
            b.add("syndata", 67, "syndata:tls_mod", vec![syn_mod]);
        }
    }
}

/// Appends TTL, auto-TTL, fooled fake, dual/padencap TLS fake, and pre-SYN TCP strategies.
fn add_tcp_fake_strategies(b: &mut CatalogBuilder, rules: &StrategyRulesCatalog, level: ScanLevel)
{
    let (proto, ipv, payload, blob) = (
        b.proto,
        b.ipv,
        b.proto
            .l7_payload(),
        b.proto
            .default_fake_blob(),
    );
    let tcp = &rules.tcp;
    for &ttl in select_by_level(level, &tcp.ttl_quick, &tcp.ttl_standard, &tcp.ttl_force)
    {
        let ttl_s = ttl.to_string();
        b.add(
            "fake",
            45,
            &format!("fake:ttl={ttl}"),
            vec![make_action("fake", payload, &[("blob", blob), (ipv.ttl_key(), &ttl_s)])],
        );
    }
    for &d in select_by_level(level, &tcp.autottl_quick, &tcp.autottl_standard, &tcp.autottl_force)
    {
        let spec = format!("-{d},3-20");
        b.add(
            "fake",
            48,
            &format!("fake:autottl=-{d}"),
            vec![make_action("fake", payload, &[("blob", blob), (ipv.autottl_key(), &spec)])],
        );
    }
    for fooling in tcp_foolings(rules, level, ipv)
    {
        let base_fake = make_fooled_action("fake", payload, &[("blob", blob)], fooling);
        b.add("fake", 50, &format!("fake:{fooling}"), vec![base_fake.clone()]);
        if proto != ProbeProtocol::Http && level != ScanLevel::Quick
        {
            let mod_fake =
                make_fooled_action("fake", payload, &[("blob", blob), ("tls_mod", "rnd,dupsid")], fooling);
            b.add(
                "fake",
                52,
                &format!("fake:dual:{fooling}"),
                vec![
                    make_fooled_action("fake", payload, &[("blob", "0x00000000")], fooling),
                    mod_fake.clone(),
                ],
            );
            b.add("fake", 54, &format!("fake:tls_mod:{fooling}"), vec![mod_fake]);
            b.add(
                "fake",
                55,
                &format!("fake:padencap:{fooling}"),
                vec![make_fooled_action(
                    "fake",
                    payload,
                    &[("blob", blob), ("tls_mod", "rnd,dupsid,padencap")],
                    fooling,
                )],
            );
            b.add(
                "fake",
                56,
                &format!("multisplit:fake:{fooling}"),
                vec![make_fooled_action(
                    "multisplit",
                    payload,
                    &[("blob", blob), ("pos", "2"), ("nodrop", "")],
                    fooling,
                )],
            );
            if level == ScanLevel::Force && fooling.contains("tcp_md5")
            {
                let mut pre_syn = make_action("send", L7Payload::Empty, &[("tcp_md5", "")]);
                pre_syn.out_range = PacketRange {
                    from: PacketPos::ALWAYS,
                    to: PacketPos { mode: PacketPosMode::RelSeq, pos: 1 },
                    upper_cutoff: true,
                };
                b.add("fake", 58, &format!("fake+syn:{fooling}"), vec![base_fake, pre_syn]);
            }
        }
    }
}

/// Appends TCP split, disorder, `tls_rec_split`, seqovl, OOB, syndata, fake, faked, hostfake, and combo strategies.
fn add_tcp_strategies(b: &mut CatalogBuilder, rules: &StrategyRulesCatalog, level: ScanLevel)
{
    add_tcp_split_strategies(b, rules, level);
    add_tcp_fake_strategies(b, rules, level);
    add_tcp_combo_strategies(b, rules, level);
}

/// Expands the deterministic, weight-sorted candidate catalog for `(proto, level, ipv)`.
pub(super) fn build_catalog_entries(
    proto: ProbeProtocol,
    level: ScanLevel,
    ipv: IpFamily,
) -> Vec<StrategySpec>
{
    let rules = StrategyRulesCatalog::embedded();
    let mut builder = CatalogBuilder::new(proto, ipv);
    match proto
    {
        ProbeProtocol::Http =>
        {
            add_http_basic(&mut builder, rules);
            add_tcp_strategies(&mut builder, rules, level);
        }
        ProbeProtocol::Tls12 | ProbeProtocol::Tls13 => add_tcp_strategies(&mut builder, rules, level),
        ProbeProtocol::Http3 => add_quic_strategies(&mut builder, rules, level),
    }
    builder
        .out
        .sort_by(|a, b| {
            a.weight
                .cmp(&b.weight)
                .then_with(|| a.id.cmp(&b.id))
        });
    builder.out
}
