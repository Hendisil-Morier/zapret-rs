//! Integration tests for single-file sectioned `autohostlist.txt`, `net_scope`, and network-aware `merge_nfqws2_toml`.

/// Shared synthetic TCP builders for autohostlist promotion tests.
mod common;

/// File I/O and isolated temporary directories for sectioned hostlist tests.
use std::fs;
/// Unique counter preventing collisions across parallel test threads.
use std::sync::atomic::{AtomicU64, Ordering};

/// Parsed config and action builder types for `render_nfqws2_toml_with_options`.
use zapret_rs::config::{AppConfig, DesyncAction, PacketRange};
/// Core DPI desync engine tested for network-sectioned `autohostlist.txt` promotion.
use zapret_rs::desync::DesyncEngine;
/// NFQUEUE packet metadata used to trigger incoming TLS alert failure under a synthetic SSID.
use zapret_rs::intercepter::QueuedPacket;
/// Single-file section helpers, file loader signatures, and hostlist collections under test.
use zapret_rs::lists::{
    HostlistFile, SectionedHostlistEntry, append_to_list_section, mutate_hostlist_section,
    read_sectioned_hostlist_entries,
};
/// Synthetic network identity snapshots driving active profile section selection.
use zapret_rs::rawsend::{InterfaceNetworkInfo, NetworkSnapshot};
/// Strategy catalog specs, scoping builders, circular cover, and TOML merge helpers under test.
use zapret_rs::tools::{
    ActiveNetworkTarget, CoveredProfile, DomainScope, IpFamily, NetworkScope, ProbeProtocol, StrategySpec,
    TomlRenderOptions, merge_nfqws2_toml, mutate_sectioned_hostlist_file, read_hostlist_lines,
    render_nfqws2_toml_with_options,
};

/// Generates a unique temporary directory under `$TMPDIR`.
fn unique_temp_dir(prefix: &str) -> std::path::PathBuf
{
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Builds a synthetic [`NetworkSnapshot`] with one active interface.
fn snapshot_for(ifname: &str, ssid: Option<&str>, gateway_mac: Option<[u8; 6]>) -> NetworkSnapshot
{
    NetworkSnapshot {
        interfaces: vec![InterfaceNetworkInfo {
            ifindex: 5,
            ifname: ifname.to_owned(),
            ssid: ssid.map(str::to_owned),
            gateway_mac,
            is_default_route: true,
        }],
        ..NetworkSnapshot::default()
    }
    .finalize()
}

/// Verifies one `autohostlist.txt` isolates global, `[ssid:...]`, and `[gw:...]` sections on read and edit.
#[test]
fn single_file_autohostlist_isolates_and_mutates_sections()
{
    let dir = unique_temp_dir("zapret_net_sec");
    let list_path = dir.join("autohostlist.txt");

    // Seed global + Home5G + GW sections inside one single file.
    append_to_list_section(&list_path, None, "global.example").expect("append global");
    append_to_list_section(&list_path, Some("ssid:Home5G"), "home.example").expect("append Home5G");
    append_to_list_section(&list_path, Some("gw:11:22:33:44:55:66"), "office.example").expect("append GW");
    // Inserting another global domain into an already-sectioned file must stay above `[ssid:...]`.
    append_to_list_section(&list_path, None, "global2.example").expect("insert second global");

    let mut global_file = HostlistFile::from_path_section(list_path.clone(), None);
    global_file
        .load_initial()
        .expect("load global section");
    let mut home_file = HostlistFile::from_path_section(list_path.clone(), Some("ssid:Home5G".to_owned()));
    home_file
        .load_initial()
        .expect("load Home5G section");
    let mut office_file =
        HostlistFile::from_path_section(list_path.clone(), Some("gw:11:22:33:44:55:66".to_owned()));
    office_file
        .load_initial()
        .expect("load GW section");

    assert_eq!(
        global_file
            .pool
            .search("global2.example", false) as u8,
        1
    );
    assert_eq!(
        global_file
            .pool
            .search("home.example", false) as u8,
        0
    );
    assert_eq!(
        home_file
            .pool
            .search("home.example", false) as u8,
        1
    );
    assert_eq!(
        home_file
            .pool
            .search("global.example", false) as u8,
        1
    );
    assert_eq!(
        home_file
            .pool
            .search("global2.example", false) as u8,
        1
    );
    assert_eq!(
        home_file
            .pool
            .search("office.example", false) as u8,
        0
    );
    assert_eq!(
        office_file
            .pool
            .search("office.example", false) as u8,
        1
    );
    assert_eq!(
        office_file
            .pool
            .search("global.example", false) as u8,
        1
    );

    let entries = read_sectioned_hostlist_entries(&list_path);
    assert_eq!(
        entries,
        vec![
            SectionedHostlistEntry { section: None, domain: "global.example".to_owned() },
            SectionedHostlistEntry { section: None, domain: "global2.example".to_owned() },
            SectionedHostlistEntry {
                section: Some("ssid:Home5G".to_owned()),
                domain: "home.example".to_owned()
            },
            SectionedHostlistEntry {
                section: Some("gw:11:22:33:44:55:66".to_owned()),
                domain: "office.example".to_owned()
            },
        ]
    );
    assert_eq!(read_hostlist_lines(&list_path).len(), 4);

    // Deleting the sole entry under `[gw:...]` prunes the empty section header cleanly.
    let after = mutate_hostlist_section(&list_path, Some("gw:11:22:33:44:55:66"), "office.example", false)
        .expect("remove office.example");
    assert_eq!(after.len(), 3);
    let raw_after = fs::read_to_string(&list_path).expect("read updated file");
    assert!(!raw_after.contains("[gw:11:22:33:44:55:66]"));

    // Validation helper rejects invalid domains cleanly without corrupting file.
    assert!(mutate_sectioned_hostlist_file(&list_path, Some("ssid:Home5G"), "not a domain", true).is_err());

    let _ = fs::remove_dir_all(&dir);
}

/// Helper constructing an IPv4 TCP packet for deterministic handshake/RST failure tests.
fn make_tcp(addrs: ([u8; 4], [u8; 4], u16, u16), seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8>
{
    use zapret_rs::packet::{DissectedPacket, Ipv4Header, ReconstructOptions, TcpHeader, reconstruct_packet};
    reconstruct_packet(
        &DissectedPacket {
            ip: Some(Ipv4Header {
                version: 4,
                header_len: 5,
                tos: 0,
                total_len: (40 + payload.len()) as u16,
                id: 1,
                frag_off: 0x4000,
                ttl: 64,
                protocol: 6,
                checksum: 0,
                src: addrs.0,
                dst: addrs.1,
                options: Vec::new(),
            }),
            tcp: Some(TcpHeader {
                s_port: addrs.2,
                d_port: addrs.3,
                seq,
                ack,
                reserved: 0,
                data_offset: 5,
                flags,
                window: 65535,
                checksum: 0,
                urgent_ptr: 0,
                options: Vec::new(),
            }),
            payload: (!payload.is_empty()).then(|| payload.to_vec()),
            ..DissectedPacket::default()
        },
        &ReconstructOptions::default(),
    )
    .expect("tcp packet builds")
}

/// Builds a minimal valid TLS `ClientHello` record containing SNI `sni`.
fn build_tls_client_hello(sni: &str) -> Vec<u8>
{
    let host = sni.as_bytes();
    let sni_ext_len = 2 + 1 + 2 + host.len();
    let exts_len = 4 + sni_ext_len;
    let body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
    let hs_len = 4 + body_len;

    let mut out = Vec::with_capacity(5 + hs_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(hs_len as u16).to_be_bytes());
    out.push(0x01);
    out.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&[0xAA; 32]);
    out.push(0x00);
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&[0x13, 0x01]);
    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&(exts_len as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    out.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host);
    out
}

/// Verifies `ListRegistry` + runtime `promote_autohost` write promoted domains only to the active network section.
#[test]
fn engine_autohostlist_promotion_isolates_shared_file_by_network_section()
{
    use std::cell::RefCell;
    use std::net::IpAddr;
    use std::rc::Rc;
    use zapret_rs::packet::constants::{TH_ACK, TH_PUSH, TH_RST, TH_SYN};
    use zapret_rs::rawsend::{PacketSender, RawSendError};

    struct NoopSender;
    impl PacketSender for NoopSender
    {
        fn send(
            &mut self,
            _dst: IpAddr,
            _fwmark: u32,
            _ifout: Option<&str>,
            _packet: &[u8],
        ) -> Result<(), RawSendError>
        {
            Ok(())
        }
    }

    let dir = unique_temp_dir("zapret_engine_sec");
    let list_path = dir.join("autohostlist.txt");

    let toml = r#"
lua_init = [{ inline = "function noop(ctx, d) return VERDICT_PASS end" }]

[[profiles]]
name = "home-auto"
filter_tcp = ["443"]
filter_ssid = ["Home5G"]
hostlist_auto = "autohostlist.txt"
hostlist_auto_fail_threshold = 1
hostlist_auto_fail_cooldown = 0
actions = [{ func = "noop" }]

[[profiles]]
name = "work-auto"
filter_tcp = ["443"]
filter_ssid = ["WorkWiFi"]
hostlist_auto = "autohostlist.txt"
hostlist_auto_fail_threshold = 1
hostlist_auto_fail_cooldown = 0
actions = [{ func = "noop" }]
"#;
    let cfg = AppConfig::from_toml_str(toml, Some(&dir)).expect("config parses");
    let engine = DesyncEngine::with_sender(&cfg, Rc::new(RefCell::new(NoopSender))).expect("engine builds");

    let cli = [10, 0, 0, 2];
    let srv = [93, 184, 216, 34];

    // Flow 1 on Home5G promotes `blocked-home.example` into `[ssid:Home5G]`.
    engine.set_network_snapshot_for_test(snapshot_for("wlan0", Some("Home5G"), None));
    let ch_home = build_tls_client_hello("blocked-home.example");
    let packets_home = [
        (None, Some("wlan0"), make_tcp((cli, srv, 51111, 443), 1000, 0, TH_SYN, &[])),
        (Some("wlan0"), None, make_tcp((srv, cli, 443, 51111), 2000, 1001, TH_SYN | TH_ACK, &[])),
        (None, Some("wlan0"), make_tcp((cli, srv, 51111, 443), 1001, 2001, TH_ACK | TH_PUSH, &ch_home)),
        (
            Some("wlan0"),
            None,
            make_tcp((srv, cli, 443, 51111), 2001, 1001 + ch_home.len() as u32, TH_RST | TH_ACK, &[]),
        ),
    ];
    for (idx, (ifin, ifout, raw)) in packets_home
        .iter()
        .enumerate()
    {
        let _ = engine.process_packet(&QueuedPacket {
            packet_id: (idx + 1) as u32,
            mark: 0,
            ifin: *ifin,
            ifout: *ifout,
            payload: raw,
        });
    }

    // Roam to WorkWiFi and promote `blocked-work.example` into `[ssid:WorkWiFi]` inside the SAME file.
    engine.set_network_snapshot_for_test(snapshot_for("wlan0", Some("WorkWiFi"), None));
    let ch_work = build_tls_client_hello("blocked-work.example");
    let packets_work = [
        (None, Some("wlan0"), make_tcp((cli, srv, 51112, 443), 3000, 0, TH_SYN, &[])),
        (Some("wlan0"), None, make_tcp((srv, cli, 443, 51112), 4000, 3001, TH_SYN | TH_ACK, &[])),
        (None, Some("wlan0"), make_tcp((cli, srv, 51112, 443), 3001, 4001, TH_ACK | TH_PUSH, &ch_work)),
        (
            Some("wlan0"),
            None,
            make_tcp((srv, cli, 443, 51112), 4001, 3001 + ch_work.len() as u32, TH_RST | TH_ACK, &[]),
        ),
    ];
    for (idx, (ifin, ifout, raw)) in packets_work
        .iter()
        .enumerate()
    {
        let _ = engine.process_packet(&QueuedPacket {
            packet_id: (idx + 10) as u32,
            mark: 0,
            ifin: *ifin,
            ifout: *ifout,
            payload: raw,
        });
    }

    let entries = read_sectioned_hostlist_entries(&list_path);
    assert_eq!(
        entries,
        vec![
            SectionedHostlistEntry {
                section: Some("ssid:Home5G".to_owned()),
                domain: "blocked-home.example".to_owned(),
            },
            SectionedHostlistEntry {
                section: Some("ssid:WorkWiFi".to_owned()),
                domain: "blocked-work.example".to_owned(),
            },
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies `merge_nfqws2_toml` preserves distinct network slots side by side ahead of global fallbacks.
#[test]
fn merge_preserves_distinct_network_profiles_before_global_fallbacks()
{
    let spec_a = StrategySpec {
        id: "tls13:ipv4:fake:ttl=3".to_owned(),
        family: "fake",
        proto: ProbeProtocol::Tls13,
        ipv: IpFamily::V4,
        weight: 10,
        actions: vec![DesyncAction {
            func: "fake".to_owned(),
            payload_mask: 0,
            in_range: PacketRange::NEVER,
            out_range: PacketRange::ALWAYS,
            args: Default::default(),
        }],
    };
    let spec_b =
        StrategySpec { id: "tls13:ipv4:multisplit:2".to_owned(), family: "multisplit", ..spec_a.clone() };
    let cov_global = vec![CoveredProfile {
        strategy: spec_a.clone(),
        domains: vec!["a.example".to_owned()],
        avg_latency_ms: 40,
    }];
    let cov_home = vec![CoveredProfile {
        strategy: spec_b.clone(),
        domains: vec!["a.example".to_owned()],
        avg_latency_ms: 30,
    }];
    let cov_work =
        vec![CoveredProfile { strategy: spec_a, domains: vec!["b.example".to_owned()], avg_latency_ms: 20 }];

    let opts = TomlRenderOptions::default();
    let global_toml = render_nfqws2_toml_with_options(&cov_global, &opts, DomainScope::AutoHostlist, None);
    let home_target = ActiveNetworkTarget::from_snapshot(
        NetworkScope::CurrentSsid,
        &snapshot_for("wlan0", Some("Home5G"), None),
    )
    .expect("home target");
    let work_target = ActiveNetworkTarget::from_snapshot(
        NetworkScope::CurrentGateway,
        &snapshot_for("eth0", None, Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])),
    )
    .expect("work target");

    let home_toml =
        render_nfqws2_toml_with_options(&cov_home, &opts, DomainScope::AutoHostlist, Some(&home_target));
    let work_toml =
        render_nfqws2_toml_with_options(&cov_work, &opts, DomainScope::ScannedOnly, Some(&work_target));

    let step1 = merge_nfqws2_toml(&global_toml, &home_toml).expect("merge home into global");
    let final_toml = merge_nfqws2_toml(&step1, &work_toml).expect("merge work into existing");

    let cfg = AppConfig::from_toml_str(&final_toml, None).expect("merged config validates");
    assert_eq!(
        cfg.profiles
            .len(),
        3
    );
    // Scoped Work domain profile first, Home AutoHostlist second, unscoped Global AutoHostlist fallback last.
    assert!(cfg.profiles[0].has_network_filters());
    assert_eq!(
        cfg.profiles[0]
            .network_section_key()
            .as_deref(),
        Some("gw:11:22:33:44:55:66")
    );
    assert_eq!(
        cfg.profiles[1]
            .network_section_key()
            .as_deref(),
        Some("ssid:Home5G")
    );
    assert!(!cfg.profiles[2].has_network_filters());
}

/// Verifies per-section inclusions and `!` exemptions take precedence over inherited global entries.
#[test]
fn network_section_overrides_global_entries_on_conflict()
{
    let dir = unique_temp_dir("zapret_net_override");
    let list_path = dir.join("autohostlist.txt");
    fs::write(
        &list_path,
        "global-only.example\nexempt-on-home.example\n!include-on-home.example\n[ssid:Home5G]\n!exempt-on-home.example\ninclude-on-home.example\n",
    )
    .expect("write fixture");

    let mut home_file = HostlistFile::from_path_section(list_path.clone(), Some("ssid:Home5G".to_owned()));
    home_file
        .load_initial()
        .expect("load Home5G");
    assert_eq!(
        home_file
            .pool
            .search("global-only.example", false) as u8,
        1
    );
    assert_eq!(
        home_file
            .pool
            .search("exempt-on-home.example", false) as u8,
        2
    );
    assert_eq!(
        home_file
            .pool
            .search("include-on-home.example", false) as u8,
        1
    );

    let mut global_file = HostlistFile::from_path_section(list_path, None);
    global_file
        .load_initial()
        .expect("load global");
    assert_eq!(
        global_file
            .pool
            .search("exempt-on-home.example", false) as u8,
        1
    );
    assert_eq!(
        global_file
            .pool
            .search("include-on-home.example", false) as u8,
        2
    );
    let _ = fs::remove_dir_all(&dir);
}
