//! Integration tests for improved autohostlist DPI detection, cooldown coalescing, sibling rollups, and active confirmation.

/// Shared interior mutability for hostlist file handles under test.
use std::cell::RefCell;
/// Localhost loopback TCP servers used to verify non-blocking active DPI confirmation.
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
/// Filesystem paths and temporary workspace cleanup.
use std::path::PathBuf;
/// Reference counting for autohostlist file wrappers and capturing packet senders.
use std::rc::Rc;
/// Background mock listener thread join handles.
use std::thread;
/// Short probe timeouts and poll backoff during asynchronous confirmation checks.
use std::time::{Duration, Instant};

/// Configuration models parsed from TOML test fixtures.
use zapret_rs::config::{AppConfig, L7Payload, L7Proto};
/// Connection tracking flow entry types for incoming TCP trigger unit verification.
use zapret_rs::conntrack::CtrackEntry;
/// Desync engine and background endpoint probe helper under test.
use zapret_rs::desync::{DesyncEngine, probe_endpoint_for_dpi};
/// Packet capture metadata fed into `DesyncEngine::process_packet`.
use zapret_rs::intercepter::QueuedPacket;
/// Autohostlist promotion, fail pool, parent domain resolver, and incoming trigger helpers.
use zapret_rs::lists::{
    AutoHostlistAction, AutoHostlistRecordCtx, AutoHostlistSettings, HostFailPool, HostlistCollection,
    HostlistFile, HostlistRef, check_tcp_incoming_trigger, record_autohost_failure, safe_parent_domain,
};
/// Packet wire headers, TCP flag masks, and IPv4/TCP packet constructor.
use zapret_rs::packet::{
    DissectedPacket, IPPROTO_TCP, Ipv4Header, ReconstructOptions, TH_ACK, TH_FIN, TH_PUSH, TH_RST, TH_SYN,
    TcpHeader, reconstruct_packet,
};
/// TLS fatal alert and HTTP DPI block detectors.
use zapret_rs::protocol::{http_reply_looks_like_dpi_block, is_tls_fatal_alert};

/// Creates a clean temporary test directory under `std::env::temp_dir()`.
fn clean_temp_dir(label: &str) -> PathBuf
{
    let dir = std::env::temp_dir().join(format!("zapret-rs-ah-imp-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Builds a minimal IPv4/TCP wire packet for end-to-end engine simulation.
fn build_tcp4(addrs: ([u8; 4], [u8; 4], u16, u16), seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8>
{
    let (src, dst, sp, dp) = addrs;
    let dis = DissectedPacket {
        ip: Some(Ipv4Header {
            version: 4,
            header_len: 5,
            tos: 0,
            total_len: 0,
            id: 1,
            frag_off: 0,
            ttl: 64,
            protocol: IPPROTO_TCP,
            checksum: 0,
            src,
            dst,
            options: Vec::new(),
        }),
        tcp: Some(TcpHeader {
            s_port: sp,
            d_port: dp,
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
    };
    reconstruct_packet(&dis, &ReconstructOptions::default()).expect("reconstruct tcp4")
}

/// Verifies `rseq == 0` RST, TLS Fatal Alert, premature FIN, HTTP 451, and `<meta refresh>` triggers.
#[test]
fn incoming_dpi_triggers_cover_rseq0_rst_tls_alert_early_fin_451_and_meta_refresh()
{
    let settings = AutoHostlistSettings::default();

    // 1. Forged `TH_RST` at exact `server.seq0` (`rseq == 0`), while `SYN+ACK` at `rseq == 0` stays `None`.
    let mut synack_entry = CtrackEntry::new(None).expect("entry");
    synack_entry.hostname_ah_check = true;
    synack_entry
        .pos
        .server
        .seq0 = 7000;
    synack_entry
        .pos
        .server
        .seq_last = 7000;
    assert_eq!(
        check_tcp_incoming_trigger(&mut synack_entry, TH_SYN | TH_ACK, None, L7Payload::Empty, &settings),
        None
    );
    let mut rst0 = CtrackEntry::new(None).expect("entry");
    rst0.hostname_ah_check = true;
    rst0.pos
        .server
        .seq0 = 7000;
    rst0.pos
        .server
        .seq_last = 7000;
    assert_eq!(check_tcp_incoming_trigger(&mut rst0, TH_RST, None, L7Payload::Empty, &settings), Some(true));

    // 2. Plaintext TLS Fatal Alert (`0x15 0x03 0x03 0x00 0x02 0x02 0x28`), ignoring warning/ciphertext alerts.
    let fatal_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    let warning_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
    let encrypted_alert = [0x15, 0x03, 0x03, 0x00, 0x16, 0x02, 0x28];
    assert!(is_tls_fatal_alert(&fatal_alert));
    assert!(!is_tls_fatal_alert(&warning_alert));
    assert!(!is_tls_fatal_alert(&encrypted_alert));

    let mut tls_alert_entry = CtrackEntry::new(None).expect("entry");
    tls_alert_entry.hostname_ah_check = true;
    tls_alert_entry.l7proto = L7Proto::Tls;
    tls_alert_entry
        .pos
        .server
        .seq0 = 7000;
    tls_alert_entry
        .pos
        .server
        .seq_last = 7001;
    assert_eq!(
        check_tcp_incoming_trigger(
            &mut tls_alert_entry,
            TH_ACK | TH_PUSH,
            Some(&fatal_alert),
            L7Payload::Unknown,
            &settings
        ),
        Some(true)
    );

    // 3. Premature empty `TH_FIN` when server sent 0 payload packets after client TLS ClientHello.
    let mut fin_entry = CtrackEntry::new(None).expect("entry");
    fin_entry.hostname_ah_check = true;
    fin_entry.l7proto = L7Proto::Tls;
    fin_entry
        .pos
        .client
        .pdcounter = 1;
    fin_entry
        .pos
        .server
        .pdcounter = 0;
    fin_entry
        .pos
        .server
        .seq0 = 7000;
    fin_entry
        .pos
        .server
        .seq_last = 7001;
    assert_eq!(
        check_tcp_incoming_trigger(&mut fin_entry, TH_FIN | TH_ACK, None, L7Payload::Empty, &settings),
        Some(true)
    );

    let mut normal_fin = CtrackEntry::new(None).expect("entry");
    normal_fin.hostname_ah_check = true;
    normal_fin.l7proto = L7Proto::Tls;
    normal_fin
        .pos
        .client
        .pdcounter = 1;
    normal_fin
        .pos
        .server
        .pdcounter = 1;
    normal_fin
        .pos
        .server
        .seq0 = 7000;
    normal_fin
        .pos
        .server
        .seq_last = 7001;
    assert_eq!(
        check_tcp_incoming_trigger(&mut normal_fin, TH_FIN | TH_ACK, None, L7Payload::Empty, &settings),
        None
    );

    // 4. HTTP 451 + off-SLD HTML `<meta http-equiv="refresh">` block pages, while same-SLD refresh stays allowed.
    let http_451 = b"HTTP/1.1 451 Unavailable For Legal Reasons\r\nContent-Length: 0\r\n\r\n";
    let meta_block = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><meta http-equiv=\"refresh\" content=\"0;url=http://block.isp.invalid/deny\"></head></html>";
    let meta_same =
        b"HTTP/1.1 200 OK\r\n\r\n<meta http-equiv=\"refresh\" content=\"0;url=https://cdn.example.com/\">";
    assert!(http_reply_looks_like_dpi_block(http_451, "example.com", false));
    assert!(http_reply_looks_like_dpi_block(meta_block, "example.com", false));
    assert!(!http_reply_looks_like_dpi_block(meta_same, "www.example.com", false));
}

/// Asserts expected promoted and preserved domains in `auto_path`.
fn assert_autohostlist_contents(auto_path: &std::path::Path)
{
    let content = std::fs::read_to_string(auto_path).expect("read autolist");
    assert!(content.contains("single.example\n"));
    assert!(content.contains("multi.example\n"));
    assert!(!content.contains("\nexempt.example\n"));
    assert!(!content.contains("github.io\n"));
}

/// Asserts public-suffix-safe parent extraction across sample hosts and IPs.
fn assert_safe_parent_domains()
{
    assert_eq!(safe_parent_domain("cdn1.blocked.example"), Some("blocked.example"));
    assert_eq!(safe_parent_domain("cdn1.blocked.co.uk"), Some("blocked.co.uk"));
    assert_eq!(safe_parent_domain("blocked.co.uk"), None);
    assert_eq!(safe_parent_domain("user1.github.io"), None);
    assert_eq!(safe_parent_domain("192.0.2.1"), None);
}

/// Verifies burst cooldown coalescing and public-suffix-safe sibling subdomain promotion.
#[test]
fn cooldown_coalesces_parallel_bursts_and_siblings_promote_safely()
{
    assert_safe_parent_domains();

    let dir = clean_temp_dir("cooldown-sib");
    let auto_path = dir.join("auto.txt");
    std::fs::write(&auto_path, "!exempt.example\n").expect("seed auto");
    let autolist = Rc::new(RefCell::new(HostlistFile::from_path(auto_path.clone())));
    autolist
        .borrow_mut()
        .load_initial()
        .expect("load auto");
    let hostlists = HostlistCollection {
        include: vec![HostlistRef { file: Rc::clone(&autolist), is_autolist: true }],
        exclude: Vec::new(),
    };
    let mut fail_pool = HostFailPool::new();
    let settings = AutoHostlistSettings {
        fail_threshold: 2,
        fail_cooldown_sec: 2,
        sibling_threshold: 2,
        ..AutoHostlistSettings::default()
    };

    let mut record = |host: &str, now_sec: i64| -> AutoHostlistAction {
        let mut ctx = AutoHostlistRecordCtx {
            settings: &settings,
            fail_pool: &mut fail_pool,
            hostlists: &hostlists,
            autolist_file: &autolist,
            debug_log: None,
            profile_n: 1,
            profile_name: "auto",
            client_label: "127.0.0.1:1234",
            l7proto: L7Proto::Tls,
            now_sec,
        };
        record_autohost_failure(&mut ctx, host, false)
    };

    // Rapid retry inside 2s cooldown is coalesced; at t+2 it counts and promotes `single.example`.
    assert_eq!(record("single.example", 100), AutoHostlistAction::FailCounted(1));
    assert_eq!(record("single.example", 101), AutoHostlistAction::Ignored);
    assert_eq!(record("single.example", 102), AutoHostlistAction::AddedToList);

    // Distinct failing siblings `cdn1.multi.example` + `cdn2.multi.example` promote `multi.example` immediately.
    assert_eq!(record("cdn1.multi.example", 200), AutoHostlistAction::FailCounted(1));
    assert_eq!(record("cdn2.multi.example", 200), AutoHostlistAction::AddedToList);

    // Exempt parent `exempt.example` must NOT be promoted via failing children or sibling rollup.
    assert_eq!(record("a.exempt.example", 300), AutoHostlistAction::FailCounted(1));
    assert_eq!(record("b.exempt.example", 300), AutoHostlistAction::FailCounted(1));
    assert_eq!(record("a.exempt.example", 302), AutoHostlistAction::SkippedDuplicateOrExempt);

    // Shared PaaS `github.io` must NOT collapse `a.github.io` + `b.github.io`.
    assert_eq!(record("a.github.io", 400), AutoHostlistAction::FailCounted(1));
    assert_eq!(record("b.github.io", 400), AutoHostlistAction::FailCounted(1));

    assert_autohostlist_contents(&auto_path);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Spawns a single-shot TCP server replying with a static byte slice after reading ClientHello.
fn spawn_canned_tcp_responder(payload: &'static [u8], accept_count: usize) -> (u16, thread::JoinHandle<()>)
{
    let srv = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
    let port = srv
        .local_addr()
        .expect("addr")
        .port();
    let handle = thread::spawn(move || {
        for mut s in srv
            .incoming()
            .take(accept_count)
            .flatten()
        {
            let mut discard = [0u8; 1024];
            let _ = s.read(&mut discard);
            let _ = s.write_all(payload);
        }
    });
    (port, handle)
}

/// Verifies `probe_endpoint_for_dpi` and end-to-end `DesyncEngine` background `confirm_block` promotion.
#[test]
fn background_active_confirmation_verifies_tls_and_http_blocks_and_healthy_origins()
{
    let dir = clean_temp_dir("confirm");
    let auto_path = dir.join("auto.txt");

    let (alert_port, alert_handle) =
        spawn_canned_tcp_responder(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28], 2);
    let mut sh = [0u8; 64];
    sh[..11].copy_from_slice(&[0x16, 0x03, 0x03, 0x00, 59, 0x02, 0x00, 0x00, 55, 0x03, 0x03]);
    let (ok_port, ok_handle) = spawn_canned_tcp_responder(Box::leak(Box::new(sh)), 1);
    let (http_port, http_handle) = spawn_canned_tcp_responder(
        b"HTTP/1.1 451 Unavailable For Legal Reasons\r\nContent-Length: 0\r\n\r\n",
        1,
    );

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let timeout = Duration::from_secs(2);
    assert_eq!(
        probe_endpoint_for_dpi(loopback, alert_port, "dpi.example", false, L7Proto::Tls, 0, timeout),
        Some(true)
    );
    assert_eq!(
        probe_endpoint_for_dpi(loopback, ok_port, "ok.example", false, L7Proto::Tls, 0, timeout),
        Some(false)
    );
    assert_eq!(
        probe_endpoint_for_dpi(loopback, http_port, "censored.example", false, L7Proto::Http, 0, timeout),
        Some(true)
    );

    // Closed port returns `None` (`Inconclusive`) instead of misclassifying offline reachability.
    let closed_srv = TcpListener::bind(("127.0.0.1", 0)).expect("ephemeral");
    let closed_port = closed_srv
        .local_addr()
        .expect("addr")
        .port();
    drop(closed_srv);
    assert_eq!(
        probe_endpoint_for_dpi(loopback, closed_port, "down.example", false, L7Proto::Tls, 0, timeout),
        None
    );

    // End-to-end `DesyncEngine`: single passive failure (`fail_threshold = 3`) promotes via background confirmation!
    let toml = format!(
        "[[profiles]]\nfilter_tcp = [\"{alert_port}\"]\nhostlist_auto = \"{}\"\nhostlist_auto_fail_threshold = 3\nhostlist_auto_confirm = true\n",
        auto_path.display()
    );
    let cfg = AppConfig::from_toml_str(&toml, None).expect("valid TOML");
    let engine = DesyncEngine::new(&cfg).expect("engine");

    let client = [10, 0, 0, 2];
    let server = [127, 0, 0, 1];
    let syn = build_tcp4((client, server, 41000, alert_port), 1000, 0, TH_SYN, &[]);
    let synack = build_tcp4((server, client, alert_port, 41000), 2000, 1001, TH_SYN | TH_ACK, &[]);
    let ch = zapret_rs::protocol::tls_mod(
        &zapret_rs::protocol::FakeTlsMod {
            sni: "confirmed.example".to_owned(),
            mod_flags: zapret_rs::protocol::FAKE_TLS_MOD_SNI,
        },
        None,
        &zapret_rs::config::FAKE_TLS_CLIENTHELLO_DEFAULT,
    )
    .expect("client hello");
    let ch_pkt = build_tcp4((client, server, 41000, alert_port), 1001, 2001, TH_ACK | TH_PUSH, &ch);
    let rst_pkt =
        build_tcp4((server, client, alert_port, 41000), 2001, 1001 + ch.len() as u32, TH_RST | TH_ACK, &[]);

    for (id, raw) in [(1, &syn), (2, &synack), (3, &ch_pkt), (4, &rst_pkt)]
    {
        let _ = engine.process_packet(&QueuedPacket {
            packet_id: id,
            mark: 0,
            ifin: None,
            ifout: None,
            payload: raw,
        });
    }

    // Drain asynchronous confirmation results via normal packet tick until `confirmed.example` lands on disk.
    let tick_pkt = build_tcp4((client, server, 41001, alert_port), 1000, 0, TH_SYN, &[]);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline
    {
        let _ = engine.process_packet(&QueuedPacket {
            packet_id: 99,
            mark: 0,
            ifin: None,
            ifout: None,
            payload: &tick_pkt,
        });
        if std::fs::read_to_string(&auto_path).is_ok_and(|s| s.contains("confirmed.example"))
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let promoted = std::fs::read_to_string(&auto_path).unwrap_or_default();
    drop(engine);
    let _ = alert_handle.join();
    let _ = ok_handle.join();
    let _ = http_handle.join();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(promoted.contains("confirmed.example"), "expected confirmed.example in {promoted}");
}

/// Verifies bare IP literals are skipped by default (`ignore_ip = true`) and allowed on `hostlist_auto_ignore_ip = false`.
#[test]
fn autohostlist_ignores_bare_ip_literals_by_default_and_allows_opt_in()
{
    assert!(AutoHostlistSettings::default().ignore_ip);

    let dir = clean_temp_dir("ignore-ip");
    let auto_default = dir.join("auto-default.txt");
    let toml_default = format!(
        "[[profiles]]\nfilter_tcp = [\"80\"]\nhostlist_auto = \"{}\"\nhostlist_auto_fail_threshold = 1\nhostlist_auto_fail_cooldown = 0\n",
        auto_default.display()
    );
    let engine_default =
        DesyncEngine::new(&AppConfig::from_toml_str(&toml_default, None).expect("default TOML"))
            .expect("engine default");

    let client = [10, 0, 0, 2];
    let server = [172, 237, 72, 43];
    let http_req = b"GET / HTTP/1.1\r\nHost: 172.237.72.43\r\n\r\n";
    let drive_http_rst = |eng: &DesyncEngine| {
        let syn = build_tcp4((client, server, 42000, 80), 1000, 0, TH_SYN, &[]);
        let synack = build_tcp4((server, client, 80, 42000), 2000, 1001, TH_SYN | TH_ACK, &[]);
        let req = build_tcp4((client, server, 42000, 80), 1001, 2001, TH_ACK | TH_PUSH, http_req);
        let rst =
            build_tcp4((server, client, 80, 42000), 2001, 1001 + http_req.len() as u32, TH_RST | TH_ACK, &[]);
        for (id, raw) in [(1, &syn), (2, &synack), (3, &req), (4, &rst)]
        {
            let _ = eng.process_packet(&QueuedPacket {
                packet_id: id,
                mark: 0,
                ifin: None,
                ifout: None,
                payload: raw,
            });
        }
    };
    drive_http_rst(&engine_default);
    let default_contents = std::fs::read_to_string(&auto_default).unwrap_or_default();
    assert!(
        !default_contents.contains("172.237.72.43"),
        "bare IP must not be promoted by default: {default_contents}"
    );

    // Direct `record_autohost_failure` also rejects IP literals even if `no_subdomains` was passed false.
    let mut fail_pool = HostFailPool::new();
    let file_rc = Rc::new(RefCell::new(HostlistFile::from_path(auto_default.clone())));
    let hostlists = HostlistCollection {
        include: vec![HostlistRef { file: Rc::clone(&file_rc), is_autolist: true }],
        exclude: Vec::new(),
    };
    let settings = AutoHostlistSettings { fail_threshold: 1, ..AutoHostlistSettings::default() };
    let mut ctx = AutoHostlistRecordCtx {
        settings: &settings,
        fail_pool: &mut fail_pool,
        hostlists: &hostlists,
        autolist_file: &file_rc,
        debug_log: None,
        profile_n: 1,
        profile_name: "auto",
        client_label: "127.0.0.1:1234",
        l7proto: L7Proto::Http,
        now_sec: 100,
    };
    assert_eq!(record_autohost_failure(&mut ctx, "102.67.165.36", false), AutoHostlistAction::Ignored);
    assert_eq!(record_autohost_failure(&mut ctx, "2001:db8::1", true), AutoHostlistAction::Ignored);

    // Explicit `hostlist_auto_ignore_ip = false` restores bare-IP tracking when opted in.
    let auto_opt_in = dir.join("auto-optin.txt");
    let toml_opt_in = format!(
        "[[profiles]]\nfilter_tcp = [\"80\"]\nhostlist_auto = \"{}\"\nhostlist_auto_fail_threshold = 1\nhostlist_auto_fail_cooldown = 0\nhostlist_auto_ignore_ip = false\n",
        auto_opt_in.display()
    );
    let engine_opt_in =
        DesyncEngine::new(&AppConfig::from_toml_str(&toml_opt_in, None).expect("opt-in TOML"))
            .expect("engine opt-in");
    drive_http_rst(&engine_opt_in);
    let opt_in_contents = std::fs::read_to_string(&auto_opt_in).unwrap_or_default();
    assert!(opt_in_contents.contains("172.237.72.43"), "expected opt-in bare IP in {opt_in_contents}");
    let _ = std::fs::remove_dir_all(&dir);
}
