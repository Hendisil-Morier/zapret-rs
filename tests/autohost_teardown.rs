//! Regression tests for autohostlist teardown guards, `ct reply packets`, and trigger debug logging.

/// Filesystem operations for reading temporary autohostlist and debug log outputs.
use std::fs;
/// Temporary path construction for isolated engine test runs.
use std::path::PathBuf;

/// Runtime configuration and L7 enums driving `DesyncEngine` and unit trigger assertions.
use zapret_rs::config::{AppConfig, L7Payload, L7Proto};
/// Per-flow conntrack state verified against client-close and post-`ServerHello` guards.
use zapret_rs::conntrack::{ConnState, CtrackEntry};
/// Packet processing engine under end-to-end TLS handshake and teardown simulation.
use zapret_rs::desync::DesyncEngine;
/// Synthetic queued packet wrapper passed to `DesyncEngine::process_packet`.
use zapret_rs::intercepter::QueuedPacket;
/// Autohostlist threshold settings and TCP trigger evaluators under test.
use zapret_rs::lists::{
    AutoHostlistSettings, TcpIncomingFailReason, check_tcp_incoming_trigger_reason, check_tcp_retrans_trigger,
};
/// Packet header builders and TCP flag bitmasks used to craft wire segments.
use zapret_rs::packet::{
    DissectedPacket, IPPROTO_TCP, Ipv4Header, ReconstructOptions, TH_ACK, TH_FIN, TH_PUSH, TH_RST, TH_SYN,
    TcpHeader, reconstruct_packet,
};

/// Allocates a clean per-test directory inside `std::env::temp_dir()`.
fn temp_test_dir(tag: &str) -> PathBuf
{
    let dir = std::env::temp_dir().join(format!("zapret-rs-ah-td-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

/// Serializes an IPv4 TCP segment for feeding into [`DesyncEngine::process_packet`].
fn make_ipv4_tcp(
    endpoints: ([u8; 4], [u8; 4], u16, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    body: &[u8],
) -> Vec<u8>
{
    let (s_ip, d_ip, s_port, d_port) = endpoints;
    let pkt = DissectedPacket {
        ip: Some(Ipv4Header {
            version: 4,
            header_len: 5,
            tos: 0,
            total_len: 0,
            id: 7,
            frag_off: 0,
            ttl: 64,
            protocol: IPPROTO_TCP,
            checksum: 0,
            src: s_ip,
            dst: d_ip,
            options: Vec::new(),
        }),
        tcp: Some(TcpHeader {
            s_port,
            d_port,
            seq,
            ack,
            reserved: 0,
            data_offset: 5,
            flags,
            window: 32768,
            checksum: 0,
            urgent_ptr: 0,
            options: Vec::new(),
        }),
        payload: (!body.is_empty()).then(|| body.to_vec()),
        ..DissectedPacket::default()
    };
    reconstruct_packet(&pkt, &ReconstructOptions::default()).expect("encode tcp")
}

/// Builds a minimal valid TLS 1.2/1.3 `ClientHello` record carrying `sni`.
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
    out.push(0x00); // session_id len
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    out.extend_from_slice(&[0x01, 0x00]); // compression
    out.extend_from_slice(&(exts_len as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // server_name ext
    out.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    out.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host);
    out
}

/// Builds a minimal valid TLS `ServerHello` record (< 4096 bytes).
fn build_tls_server_hello() -> Vec<u8>
{
    let body_len: usize = 2 + 32 + 1 + 2 + 1;
    let hs_len = 4 + body_len;
    let mut out = Vec::with_capacity(5 + hs_len);
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&(hs_len as u16).to_be_bytes());
    out.push(0x02);
    out.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&[0xBB; 32]);
    out.push(0x00);
    out.extend_from_slice(&[0x13, 0x01]);
    out.push(0x00);
    out
}

#[test]
fn client_closed_and_post_server_hello_suppress_false_rst_triggers()
{
    let settings = AutoHostlistSettings::default();

    // 1. Client-initiated FIN/RST (`client_closed = true`) ignores subsequent server RST inside `incoming_maxseq`.
    let mut closed = CtrackEntry::new(None).expect("entry");
    closed.hostname_ah_check = true;
    closed.client_closed = true;
    closed
        .pos
        .server
        .seq0 = 5000;
    closed
        .pos
        .server
        .seq_last = 5100;
    assert_eq!(
        check_tcp_incoming_trigger_reason(&mut closed, TH_RST | TH_ACK, None, L7Payload::Empty, &settings),
        None
    );
    assert!(closed.failure_detect_finalized);

    // 2. Post-`ServerHello` non-retransmitted client data finalizes the flow as working (`Some(false)`).
    let mut ok_tls = CtrackEntry::new(None).expect("entry");
    ok_tls.hostname_ah_check = true;
    ok_tls.l7proto = L7Proto::Tls;
    ok_tls
        .pos
        .ipproto = IPPROTO_TCP;
    ok_tls
        .pos
        .state = ConnState::Established;
    ok_tls
        .pos
        .client
        .seq0 = 1000;
    ok_tls
        .pos
        .client
        .seq_last = 1200;
    ok_tls
        .pos
        .client
        .pos = 1250;
    ok_tls
        .pos
        .client
        .uppos_prev = 1200;
    ok_tls
        .pos
        .server
        .seq0 = 9000;
    ok_tls
        .pos
        .server
        .seq_last = 9200;

    let sh = build_tls_server_hello();
    assert_eq!(
        check_tcp_incoming_trigger_reason(
            &mut ok_tls,
            TH_ACK | TH_PUSH,
            Some(&sh),
            L7Payload::TlsServerHello,
            &settings,
        ),
        None
    );
    assert!(ok_tls.server_hello_seen);
    assert_eq!(check_tcp_retrans_trigger(&mut ok_tls, &settings), Some(false));
    assert!(ok_tls.failure_detect_finalized);

    // Subsequent CDN idle-timeout RST at `rseq < 4096` no longer fires.
    assert_eq!(
        check_tcp_incoming_trigger_reason(&mut ok_tls, TH_RST, None, L7Payload::Empty, &settings),
        None
    );

    // 3. Genuine DPI RST before handshake completion still returns `Some(Err(Rst { rseq }))`.
    let mut dpi_rst = CtrackEntry::new(None).expect("entry");
    dpi_rst.hostname_ah_check = true;
    dpi_rst
        .pos
        .server
        .seq0 = 4000;
    dpi_rst
        .pos
        .server
        .seq_last = 4001;
    assert_eq!(
        check_tcp_incoming_trigger_reason(&mut dpi_rst, TH_RST, None, L7Payload::Empty, &settings),
        Some(Err(TcpIncomingFailReason::Rst { rseq: 1 }))
    );
}

#[test]
fn engine_ignores_healthy_short_tls_and_logs_dpi_rst_reason()
{
    let dir = temp_test_dir("engine-tls");
    let auto_path = dir.join("autohostlist.txt");
    let debug_path = dir.join("auto-debug.log");
    let toml_cfg = format!(
        "hostlist_auto_debug = \"{}\"\n\n[[profiles]]\nname = \"tls\"\nfilter_tcp = [\"443\"]\nfilter_l7 = [\"tls\"]\nhostlist_auto = \"{}\"\nhostlist_auto_fail_threshold = 2\nhostlist_auto_fail_cooldown = 0\n",
        debug_path.display(),
        auto_path.display(),
    );
    let engine =
        DesyncEngine::new(&AppConfig::from_toml_str(&toml_cfg, None).expect("parse toml")).expect("engine");

    let cli = [192, 168, 22, 34];
    let srv = [142, 250, 4, 91];
    let ch_yt = build_tls_client_hello("www.youtube.com");
    let sh = build_tls_server_hello();
    let app_fin_rec = [0x17, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    let feed = |id: u32, raw: &[u8]| {
        let _ = engine.process_packet(&QueuedPacket {
            packet_id: id,
            mark: 0,
            ifin: None,
            ifout: None,
            payload: raw,
        });
    };

    // Flow A: Client aborts Happy Eyeballs TLS socket with FIN, then server replies RST -> ignored.
    feed(1, &make_ipv4_tcp((cli, srv, 51001, 443), 1000, 0, TH_SYN, &[]));
    feed(2, &make_ipv4_tcp((srv, cli, 443, 51001), 2000, 1001, TH_SYN | TH_ACK, &[]));
    feed(3, &make_ipv4_tcp((cli, srv, 51001, 443), 1001, 2001, TH_ACK | TH_PUSH, &ch_yt));
    let next_c = 1001 + ch_yt.len() as u32;
    feed(4, &make_ipv4_tcp((cli, srv, 51001, 443), next_c, 2001, TH_FIN | TH_ACK, &[]));
    feed(5, &make_ipv4_tcp((srv, cli, 443, 51001), 2001, next_c + 1, TH_RST | TH_ACK, &[]));

    // Flow B: Small (< 4096 B) completed TLS 1.3 handshake followed by server idle-timeout RST -> ignored.
    feed(10, &make_ipv4_tcp((cli, srv, 51002, 443), 3000, 0, TH_SYN, &[]));
    feed(11, &make_ipv4_tcp((srv, cli, 443, 51002), 4000, 3001, TH_SYN | TH_ACK, &[]));
    feed(12, &make_ipv4_tcp((cli, srv, 51002, 443), 3001, 4001, TH_ACK | TH_PUSH, &ch_yt));
    let c2 = 3001 + ch_yt.len() as u32;
    feed(13, &make_ipv4_tcp((srv, cli, 443, 51002), 4001, c2, TH_ACK | TH_PUSH, &sh));
    let s2 = 4001 + sh.len() as u32;
    feed(14, &make_ipv4_tcp((cli, srv, 51002, 443), c2, s2, TH_ACK | TH_PUSH, &app_fin_rec));
    let c3 = c2 + app_fin_rec.len() as u32;
    feed(15, &make_ipv4_tcp((srv, cli, 443, 51002), s2, c3, TH_RST | TH_ACK, &[]));

    assert!(
        !debug_path.exists()
            || !fs::read_to_string(&debug_path)
                .unwrap_or_default()
                .contains("www.youtube.com"),
        "healthy aborted or short-handshake TLS flows must not increment fail counter"
    );

    // Flow C: Blocked domain receives immediate DPI RST after ClientHello -> logs reason + fail counter.
    let ch_blk = build_tls_client_hello("blocked.example");
    feed(20, &make_ipv4_tcp((cli, srv, 51003, 443), 7000, 0, TH_SYN, &[]));
    feed(21, &make_ipv4_tcp((srv, cli, 443, 51003), 8000, 7001, TH_SYN | TH_ACK, &[]));
    feed(22, &make_ipv4_tcp((cli, srv, 51003, 443), 7001, 8001, TH_ACK | TH_PUSH, &ch_blk));
    feed(23, &make_ipv4_tcp((srv, cli, 443, 51003), 8001, 7001 + ch_blk.len() as u32, TH_RST | TH_ACK, &[]));

    let dbg = fs::read_to_string(&debug_path).expect("read auto-debug.log");
    assert!(
        dbg.contains("blocked.example") && dbg.contains("rseq 1 : incoming RST"),
        "missing RST reason: {dbg}"
    );
    assert!(dbg.contains("fail counter 1/2"), "missing fail counter: {dbg}");

    let _ = fs::remove_dir_all(&dir);
}
