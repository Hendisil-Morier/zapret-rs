//! Integration tests for `DesyncEngine` per-network profile matching, `network_epoch` roaming, and IPC status.

/// Synthetic packet builder helpers reused across desync integration suites.
mod common;

/// Temporary directory creation for sectioned `autohostlist.txt` engine tests.
use std::fs;
/// Atomics and channels for verifying `TelemetryHub` `active_network` propagation.
use std::sync::Arc;

/// Config models for profiles and global network gating.
use zapret_rs::config::AppConfig;
/// Telemetry hub metadata and status snapshot types verified for `active_network`.
use zapret_rs::control::{DaemonStatusMeta, TelemetryHub};
/// Core DPI desync engine and traced outcome classification.
use zapret_rs::desync::DesyncEngine;
/// NFQUEUE packet metadata and kernel verdict types.
use zapret_rs::intercepter::{Decision, QueuedPacket};
/// Live network snapshot models injected deterministically into `DesyncEngine`.
use zapret_rs::rawsend::{InterfaceNetworkInfo, NetworkSnapshot};
/// Telemetry counters and high-level `PacketOutcome`.
use zapret_rs::telemetry::{PacketCounters, PacketOutcome};

/// Shared synthetic TCP packet helper.
use common::build_ipv4_tcp;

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

/// Builds a mock sender-backed [`DesyncEngine`] so tests run cross-platform without raw sockets.
fn mock_engine(cfg: &AppConfig) -> DesyncEngine
{
    use std::cell::RefCell;
    use std::net::IpAddr;
    use std::rc::Rc;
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

    DesyncEngine::with_sender(cfg, Rc::new(RefCell::new(NoopSender))).expect("engine builds")
}

/// Verifies profile selection across SSID, wired gateway MAC, and roaming `network_epoch` invalidation on an active flow.
#[test]
fn desync_engine_switches_profiles_on_network_roam()
{
    let toml = r#"
lua_init = [
    { inline = """
        function home_act(ctx, desync)
            return VERDICT_DROP
        end
        function wired_act(ctx, desync)
            return VERDICT_DROP
        end
        function fallback_act(ctx, desync)
            return VERDICT_DROP
        end
    """ }
]

[[profiles]]
name = "home-wifi"
filter_tcp = ["443"]
filter_ssid = ["Home5G"]
actions = [{ func = "home_act" }]

[[profiles]]
name = "office-gw"
filter_tcp = ["443"]
filter_iface = ["eth0"]
filter_gateway = ["11:22:33:44:55:66"]
actions = [{ func = "wired_act" }]

[[profiles]]
name = "global-fallback"
filter_tcp = ["443"]
actions = [{ func = "fallback_act" }]
"#;
    let cfg = AppConfig::from_toml_str(toml, None).expect("config parses");
    let engine = mock_engine(&cfg);

    // Connect to Home5G Wi-Fi on `wlan0`.
    assert!(engine.set_network_snapshot_for_test(snapshot_for(
        "wlan0",
        Some("Home5G"),
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
    )));
    assert_eq!(
        engine
            .active_network_summary()
            .as_deref(),
        Some("SSID Home5G (wlan0 | gw aa:bb:cc:dd:ee:ff)")
    );

    // Same 5-tuple TCP flow first hits `home-wifi` and caches its profile on conntrack.
    let raw_p1 = build_ipv4_tcp(51000, 443, b"\x16\x03\x01\x00\x05first");
    let pkt_wlan = QueuedPacket { packet_id: 1, mark: 0, ifin: None, ifout: Some("wlan0"), payload: &raw_p1 };
    let (dec1, out1) = engine.process_packet_traced(&pkt_wlan);
    assert_eq!(dec1, Decision::Drop);
    assert_eq!(out1, PacketOutcome::Desync(Some("home-wifi".to_owned())));

    // Roam to wired Office Ethernet (`eth0`, gateway `11:22:33:44:55:66`) -> epoch bumps & invalidates flow cache!
    assert!(engine.set_network_snapshot_for_test(snapshot_for(
        "eth0",
        None,
        Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
    )));
    let raw_p2 = build_ipv4_tcp(51000, 443, b"\x16\x03\x01\x00\x06second");
    let pkt_eth = QueuedPacket { packet_id: 2, mark: 0, ifin: None, ifout: Some("eth0"), payload: &raw_p2 };
    let (dec2, out2) = engine.process_packet_traced(&pkt_eth);
    assert_eq!(dec2, Decision::Drop);
    assert_eq!(out2, PacketOutcome::Desync(Some("office-gw".to_owned())));

    // Roam to an unknown cafe Wi-Fi -> falls back cleanly to `global-fallback`.
    assert!(engine.set_network_snapshot_for_test(snapshot_for(
        "wlan0",
        Some("CafeFree"),
        Some([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]),
    )));
    let (dec3, out3) = engine.process_packet_traced(&pkt_wlan);
    assert_eq!(dec3, Decision::Drop);
    assert_eq!(out3, PacketOutcome::Desync(Some("global-fallback".to_owned())));
}

/// Verifies top-level global `ssid_filter` gates packet desync and `TelemetryHub` tracks `active_network`.
#[test]
fn global_ssid_filter_and_hub_active_network_update_on_roam()
{
    let toml = r#"
ssid_filter = ["TrustedWifi"]
lua_init = [
    { inline = """
        function drop_all(ctx, desync)
            return VERDICT_DROP
        end
    """ }
]

[[profiles]]
name = "trusted"
filter_tcp = ["443"]
actions = [{ func = "drop_all" }]
"#;
    let cfg = AppConfig::from_toml_str(toml, None).expect("config parses");
    let engine = mock_engine(&cfg);

    let hub = TelemetryHub::new(
        Arc::new(PacketCounters::default()),
        DaemonStatusMeta {
            version: "test".to_owned(),
            pid: 1,
            qnum: 200,
            fwmark: 0x4000_0000,
            intercept: true,
            profile_names: vec!["trusted".to_owned()],
            config_path: None,
        },
        20,
    );

    let raw = build_ipv4_tcp(52000, 443, b"payload");
    let pkt = QueuedPacket { packet_id: 1, mark: 0, ifin: None, ifout: Some("wlan0"), payload: &raw };

    // On untrusted Wi-Fi, global `ssid_filter` passes traffic untouched.
    engine.set_network_snapshot_for_test(snapshot_for("wlan0", Some("PublicHotspot"), None));
    assert_eq!(engine.process_packet(&pkt), Decision::Pass);
    hub.sync_active_network(engine.network_epoch(), || engine.active_network_summary());
    assert_eq!(
        hub.status_snapshot()
            .active_network
            .as_deref(),
        Some("SSID PublicHotspot (wlan0)")
    );

    // After switching onto `TrustedWifi`, packets immediately desync and `Status` reflects new SSID.
    engine.set_network_snapshot_for_test(snapshot_for("wlan0", Some("TrustedWifi"), None));
    assert_eq!(engine.process_packet(&pkt), Decision::Drop);
    hub.sync_active_network(engine.network_epoch(), || engine.active_network_summary());
    assert_eq!(
        hub.status_snapshot()
            .active_network
            .as_deref(),
        Some("SSID TrustedWifi (wlan0)")
    );
}

/// Verifies an SSID-scoped `hostlist_auto` profile matches global entries in `autohostlist.txt` while keeping `[ssid:...]` entries isolated.
#[test]
fn ssid_profile_inherits_global_autohostlist_entries()
{
    let dir = std::env::temp_dir().join(format!("zapret-global-ns-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    fs::write(dir.join("autohostlist.txt"), "global-site.example\n[ssid:Dung Chau]\nssid-only.example\n")
        .expect("write autohostlist");

    let toml = r#"
lua_init = [{ inline = "function drop_act(ctx, d) return VERDICT_DROP end" }]

[[profiles]]
name = "dung-chau"
filter_tcp = ["80"]
filter_ssid = ["Dung Chau"]
hostlist_auto = "autohostlist.txt"
actions = [{ func = "drop_act" }]

[[profiles]]
name = "global-fallback"
filter_tcp = ["80"]
hostlist_auto = "autohostlist.txt"
actions = [{ func = "drop_act" }]
"#;
    let cfg = AppConfig::from_toml_str(toml, Some(&dir)).expect("config parses");
    let engine = mock_engine(&cfg);

    let send_http = |port: u16, host: &str| -> (Decision, PacketOutcome) {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let raw = build_ipv4_tcp(port, 80, req.as_bytes());
        let pkt = QueuedPacket {
            packet_id: u32::from(port),
            mark: 0,
            ifin: None,
            ifout: Some("wlan0"),
            payload: &raw,
        };
        engine.process_packet_traced(&pkt)
    };

    // On SSID `Dung Chau`, both global namespace and `[ssid:Dung Chau]` domains match `dung-chau`.
    engine.set_network_snapshot_for_test(snapshot_for("wlan0", Some("Dung Chau"), None));
    assert_eq!(
        send_http(53001, "global-site.example"),
        (Decision::Drop, PacketOutcome::Desync(Some("dung-chau".to_owned())))
    );
    assert_eq!(
        send_http(53002, "ssid-only.example"),
        (Decision::Drop, PacketOutcome::Desync(Some("dung-chau".to_owned())))
    );
    assert_eq!(send_http(53003, "unlisted.example"), (Decision::Pass, PacketOutcome::Pass));

    // On another SSID, global namespace still works via `global-fallback`, while `[ssid:Dung Chau]` stays isolated.
    engine.set_network_snapshot_for_test(snapshot_for("wlan0", Some("CafeWiFi"), None));
    assert_eq!(
        send_http(53004, "global-site.example"),
        (Decision::Drop, PacketOutcome::Desync(Some("global-fallback".to_owned())))
    );
    assert_eq!(send_http(53005, "ssid-only.example"), (Decision::Pass, PacketOutcome::Pass));

    let _ = fs::remove_dir_all(&dir);
}
