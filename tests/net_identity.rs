//! Unit and contract tests for `NetworkIdentityCache`, `nl80211`/procfs parsers, and Lua `get_ifaddrs` `ssid`.

/// OS-agnostic network identity snapshot and rate-limited roaming epoch cache under test.
use zapret_rs::rawsend::{InterfaceNetworkInfo, NetworkIdentityCache, NetworkSnapshot, probe_active_network};

/// Encodes one aligned Netlink attribute `(kind, payload)` for synthetic `nl80211` parser tests.
#[cfg(target_os = "linux")]
fn encode_nlattr(kind: u16, payload: &[u8]) -> Vec<u8>
{
    let total_len = 4 + payload.len();
    let aligned_len = (total_len + 3) & !3;
    let mut out = Vec::with_capacity(aligned_len);
    out.extend_from_slice(&(total_len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(aligned_len, 0);
    out
}

/// Verifies `nl80211` interface attribute parsing and passive associated scan IE tag `0` decoding.
#[cfg(target_os = "linux")]
#[test]
fn nl80211_interface_and_scan_parsers_decode_associated_ssid()
{
    use zapret_rs::rawsend::wlan_linux::{parse_nl80211_interface_attrs, parse_nl80211_scan_attrs};

    let mut if_attrs = Vec::new();
    if_attrs.extend_from_slice(&encode_nlattr(3, &4u32.to_ne_bytes()));
    if_attrs.extend_from_slice(&encode_nlattr(4, b"wlan0\0"));
    if_attrs.extend_from_slice(&encode_nlattr(52, b"LegacySSID"));
    let parsed_if = parse_nl80211_interface_attrs(&if_attrs).expect("interface attrs parse");
    assert_eq!(parsed_if, (4, "wlan0".to_owned(), Some("LegacySSID".to_owned())));

    // Hidden all-zero or unassociated BSS entries must be skipped cleanly; associated BSS yields SSID.
    let mut unassoc_bss = Vec::new();
    unassoc_bss.extend_from_slice(&encode_nlattr(6, b"\x00\x05Other"));
    let mut unassoc_scan = encode_nlattr(3, &4u32.to_ne_bytes());
    unassoc_scan.extend_from_slice(&encode_nlattr(47, &unassoc_bss));
    assert_eq!(parse_nl80211_scan_attrs(&unassoc_scan), None);

    // IE list: tag 1 (len 2) + tag 0 (`Home5G`).
    let ies = b"\x01\x02\x82\x84\x00\x06Home5G";
    let mut assoc_bss = Vec::new();
    assoc_bss.extend_from_slice(&encode_nlattr(9, &1u32.to_ne_bytes()));
    assoc_bss.extend_from_slice(&encode_nlattr(6, ies));
    let mut assoc_scan = encode_nlattr(3, &4u32.to_ne_bytes());
    assoc_scan.extend_from_slice(&encode_nlattr(47, &assoc_bss));
    assert_eq!(parse_nl80211_scan_attrs(&assoc_scan), Some((4, "Home5G".to_owned())));

    // Masked all-zero IE in attr 6 falls back cleanly to Beacon IEs in attr 11.
    let mut beacon_fallback_bss = Vec::new();
    beacon_fallback_bss.extend_from_slice(&encode_nlattr(9, &1u32.to_ne_bytes()));
    beacon_fallback_bss.extend_from_slice(&encode_nlattr(6, b"\x00\x06\0\0\0\0\0\0"));
    beacon_fallback_bss.extend_from_slice(&encode_nlattr(11, b"\x00\x07Beacon5"));
    let mut beacon_scan = encode_nlattr(3, &5u32.to_ne_bytes());
    beacon_scan.extend_from_slice(&encode_nlattr(47, &beacon_fallback_bss));
    assert_eq!(parse_nl80211_scan_attrs(&beacon_scan), Some((5, "Beacon5".to_owned())));
}

/// Regression test: a stale `NLMSG_ERROR (err=0)` ACK from `seq=1` must never abort a `seq=2` dump,
/// and reusing one live `GenlSocket` across `resolve_family` + `NLM_F_DUMP` must yield all entries.
#[cfg(target_os = "linux")]
#[test]
fn genl_socket_isolates_sequences_and_reuses_live_netlink_fd_without_stale_ack_abort()
{
    use zapret_rs::rawsend::wlan_linux::{GenlBatchOutcome, GenlSocket, parse_genl_datagram};

    let dump_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;

    // Stale `NLMSG_ERROR` (type=2, len=36, seq=1, err=0) left over from an earlier seq=1 transaction.
    let mut stale_ack = vec![0u8; 36];
    stale_ack[0..4].copy_from_slice(&36u32.to_ne_bytes());
    stale_ack[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
    stale_ack[8..12].copy_from_slice(&1u32.to_ne_bytes());
    let mut payloads = Vec::new();
    let outcome = parse_genl_datagram(&stale_ack, 2, dump_flags, &mut |p| payloads.push(p.to_vec()));
    assert_eq!(outcome, GenlBatchOutcome::Continue);
    assert!(payloads.is_empty());

    // Actual seq=2 multipart message (len=28, NLM_F_MULTI) + NLMSG_DONE (len=20).
    let mut batch = vec![0u8; 48];
    batch[0..4].copy_from_slice(&28u32.to_ne_bytes());
    batch[4..6].copy_from_slice(&31u16.to_ne_bytes());
    batch[6..8].copy_from_slice(&(libc::NLM_F_MULTI as u16).to_ne_bytes());
    batch[8..12].copy_from_slice(&2u32.to_ne_bytes());
    batch[20..28].copy_from_slice(b"wlan0\0\0\0");
    batch[28..32].copy_from_slice(&20u32.to_ne_bytes());
    batch[32..34].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
    batch[34..36].copy_from_slice(&(libc::NLM_F_MULTI as u16).to_ne_bytes());
    batch[36..40].copy_from_slice(&2u32.to_ne_bytes());
    let outcome2 = parse_genl_datagram(&batch, 2, dump_flags, &mut |p| payloads.push(p.to_vec()));
    assert_eq!(outcome2, GenlBatchOutcome::Done(true));
    assert_eq!(payloads, vec![b"wlan0\0\0\0".to_vec()]);

    // Live kernel `NETLINK_GENERIC` reuse test: `resolve_family` followed by `CTRL_CMD_GETFAMILY` dump on SAME fd.
    let mut sock = GenlSocket::open().expect("open live NETLINK_GENERIC socket");
    let ctrl_id = sock
        .resolve_family(b"nlctrl\0")
        .expect("resolve built-in nlctrl family");
    assert_eq!(ctrl_id, 16);
    let mut dumped_families = 0usize;
    let dump_ok = sock.transact(16, dump_flags, 3, None, |_| {
        dumped_families += 1;
    });
    assert!(dump_ok);
    assert!(dumped_families >= 1, "subsequent dump on shared GenlSocket must not abort with 0 items");
}

/// Verifies `/proc/net/route` metric prioritization and `/proc/net/arp` incomplete filtering.
#[cfg(target_os = "linux")]
#[test]
fn procfs_route_and_arp_parsers_extract_default_gateway_mac()
{
    use std::net::Ipv4Addr;
    use zapret_rs::rawsend::wlan_linux::{parse_proc_net_arp, parse_proc_net_route};

    // Little-endian `/proc/net/route` encodes `192.168.1.1` as `0101A8C0`.
    let route_txt = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
    let routes = parse_proc_net_route(route_txt);
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].0, "wlan0");
    assert_eq!(
        routes[0].1,
        Ipv4Addr::from(
            u32::from_str_radix("0101A8C0", 16)
                .expect("hex")
                .to_ne_bytes()
        )
    );
    assert_eq!(routes[0].2, 100);

    let arp_txt = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0
";
    let arp = parse_proc_net_arp(arp_txt);
    assert_eq!(arp.len(), 1);
    assert_eq!(arp[0].0, "wlan0");
    assert_eq!(arp[0].1, Ipv4Addr::new(192, 168, 1, 1));
    assert_eq!(arp[0].2, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
}

/// Verifies `NetworkIdentityCache` rate-limits at 1 Hz and increments `epoch` only when network changes.
#[test]
fn network_identity_cache_rate_limits_and_bumps_epoch_on_change()
{
    let home = NetworkSnapshot {
        interfaces: vec![InterfaceNetworkInfo {
            ifindex: 7,
            ifname: "wlan0".to_owned(),
            ssid: Some("Home5G".to_owned()),
            gateway_mac: Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
            is_default_route: true,
        }],
        ..NetworkSnapshot::default()
    }
    .finalize();

    let mut cache = NetworkIdentityCache::default();
    let e0 = cache.epoch();
    assert_eq!(e0, 1);

    // Same second after initial probe is rate-limited even if snapshot would differ.
    assert!(cache.refresh_with(10, || home.clone()));
    let e1 = cache.epoch();
    assert!(e1 > e0);
    assert_eq!(
        cache
            .snapshot()
            .display_summary()
            .as_deref(),
        Some("SSID Home5G (wlan0 | gw aa:bb:cc:dd:ee:ff)")
    );
    assert_eq!(
        cache
            .snapshot()
            .find_interface("7.0")
            .map(|i| i
                .ifname
                .as_str()),
        Some("wlan0")
    );

    let cafe = NetworkSnapshot {
        interfaces: vec![InterfaceNetworkInfo {
            ifindex: 7,
            ifname: "wlan0".to_owned(),
            ssid: Some("CafeWiFi".to_owned()),
            gateway_mac: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            is_default_route: true,
        }],
        ..NetworkSnapshot::default()
    }
    .finalize();

    assert!(!cache.refresh_with(10, || cafe.clone()));
    assert_eq!(cache.epoch(), e1);

    // Same snapshot at next second produces no epoch bump.
    assert!(!cache.refresh_with(11, || home.clone()));
    assert_eq!(cache.epoch(), e1);

    // Different snapshot at new second bumps epoch cleanly.
    assert!(cache.refresh_with(12, || cafe.clone()));
    assert!(cache.epoch() > e1);

    // Live host probe smoke check runs cleanly without panicking.
    let _ = probe_active_network();
}
