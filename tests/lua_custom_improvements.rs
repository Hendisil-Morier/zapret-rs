//! Integration tests for custom Lua runtime optimizations, `tls_rec_split`, and `zapret-auto` upgrades.

/// Shared mock [`PacketSender`] and `zapret-lib.lua` path constants.
mod common;

/// Interior mutability for sharing [`CapturingSender`] with [`DesyncEngine`].
use std::cell::RefCell;
/// Directory path resolution pointing to bundled `lua/*.lua` scripts.
use std::path::Path;
/// Single-thread reference counting for injecting [`CapturingSender`] into [`DesyncEngine`].
use std::rc::Rc;

/// Mock [`PacketSender`] capturing emitted wire packets.
use common::CapturingSender;
/// TOML config loader for instantiating [`DesyncEngine`] with bundled scripts.
use zapret_rs::config::AppConfig;
/// Stateful DPI desync engine executing Lua actions.
use zapret_rs::desync::DesyncEngine;
/// Interception packet wrapper and kernel verdict enum.
use zapret_rs::intercepter::{Decision, QueuedPacket};
/// TCP flags and option kind constants used in wire-format assertions.
use zapret_rs::packet::constants::{TH_ACK, TH_FIN, TH_PUSH, TH_SYN};
/// Packet reconstruction helpers validating emitted wire segments and headers.
use zapret_rs::packet::{ReconstructOptions, dissect_packet, reconstruct_packet};
/// Abstract packet sender trait implemented by [`CapturingSender`].
use zapret_rs::rawsend::PacketSender;

/// Workspace `lua/` directory containing the customized scripts under test.
const LUA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/lua");

/// Instantiates [`DesyncEngine`] with [`CapturingSender`] from `toml_str`.
fn engine_with_capture(toml_str: &str) -> (DesyncEngine, Rc<RefCell<CapturingSender>>)
{
    let cfg = AppConfig::from_toml_str(toml_str, Some(Path::new(LUA_DIR)))
        .expect("valid TOML config referencing bundled lua/");
    let cap = Rc::new(RefCell::new(CapturingSender::default()));
    let sender: Rc<RefCell<dyn PacketSender>> = cap.clone();
    let engine = DesyncEngine::with_sender(&cfg, sender).expect("DesyncEngine initializes");
    (engine, cap)
}

/// Builds an outgoing TCPv4 packet descriptor.
const fn out_pkt(id: u32, payload: &[u8]) -> QueuedPacket<'_>
{
    QueuedPacket { packet_id: id, mark: 0, ifin: None, ifout: Some("eth0"), payload }
}

/// Verifies `parse_hex_cached` caches decoded `0x...` blobs and `dis_shallow_copy` isolates header mutations across repeated fake/split sends.
#[test]
fn lua_lib_hex_cache_and_shallow_dissect_clone_preserve_wire_semantics()
{
    let toml = r#"
lua_init = ["zapret-lib.lua", "zapret-antidpi.lua"]
[[profiles]]
filter_tcp = ["443"]
[[profiles.actions]]
func = "fake"
payload = ["tls_client_hello"]
out_range = "a"
args = { blob = "0x1603010004deadbeef", tcp_md5 = "0123456789abcdef0123456789abcdef" }
[[profiles.actions]]
func = "multisplit"
payload = ["tls_client_hello"]
out_range = "a"
args = { pos = "1,midsld", nodrop = false }
"#;
    let (eng, cap) = engine_with_capture(toml);

    // Check parse_hex_cached directly via Lua state for hit/miss consistency.
    let cached_ok: bool = eng
        .runtime()
        .lua()
        .load(
            r#"
local a = parse_hex_cached("deadbeef")
local b = parse_hex_cached("deadbeef")
local empty = parse_hex_cached("")
local bad = parse_hex_cached("zz")
return a == "\xde\xad\xbe\xef" and rawequal(a, b) and empty == "" and bad == nil
"#,
        )
        .eval()
        .expect("eval parse_hex_cached");
    assert!(cached_ok);

    // Send TLS ClientHello twice to confirm `dis_shallow_copy` keeps `multisplit` clean after `fake` applied `tcp_md5`.
    let ch = include_bytes!("fixtures/fake/tls_clienthello_www_google_com.bin");
    let syn = common::build_ipv4_tcp(50123, 443, &[]);
    let mut dis_syn = dissect_packet(&syn, true);
    dis_syn
        .tcp
        .as_mut()
        .expect("tcp")
        .flags = TH_SYN;
    let syn_wire = reconstruct_packet(&dis_syn, &ReconstructOptions::default()).expect("syn wire");
    assert_eq!(eng.process_packet(&out_pkt(1, &syn_wire)), Decision::Pass);

    let pkt = common::build_ipv4_tcp(50123, 443, ch);
    let mut dis_ch = dissect_packet(&pkt, false);
    dis_ch
        .tcp
        .as_mut()
        .expect("tcp")
        .flags = TH_ACK | TH_PUSH;
    let pkt_wire = reconstruct_packet(&dis_ch, &ReconstructOptions::default()).expect("ch wire");
    assert_eq!(eng.process_packet(&out_pkt(2, &pkt_wire)), Decision::Drop);

    let pkts = &cap
        .borrow()
        .packets;
    assert_eq!(pkts.len(), 4, "1 fake + 3 multisplit segments");
    let fake_dis = dissect_packet(&pkts[0].data, false);
    assert_eq!(
        fake_dis
            .payload
            .as_deref(),
        Some(&[0x16, 0x03, 0x01, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef][..])
    );
    assert!(
        !fake_dis
            .tcp
            .as_ref()
            .expect("fake tcp")
            .options
            .is_empty(),
        "fake packet must carry injected TCP MD5 option"
    );

    // Confirm multisplit real segments were unaffected by `fake`'s TCP MD5 mutation.
    let mut reassembled = Vec::new();
    for seg in &pkts[1..]
    {
        let seg_dis = dissect_packet(&seg.data, false);
        assert!(
            seg_dis
                .tcp
                .as_ref()
                .expect("seg tcp")
                .options
                .is_empty(),
            "real split segment must not leak fake tcp_md5 option"
        );
        reassembled.extend_from_slice(
            seg_dis
                .payload
                .as_deref()
                .unwrap_or_default(),
        );
    }
    assert_eq!(reassembled.as_slice(), ch.as_slice());
}

/// Builds an incoming IPv4/TCP wire packet (`SRV_IP:443 -> CLI_IP:sport`).
fn build_srv_to_cli_tcp4(sport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8>
{
    let base = common::build_ipv4_tcp(443, sport, payload);
    let mut dis = dissect_packet(&base, true);
    let ip = dis
        .ip
        .as_mut()
        .expect("ip4");
    ip.src = [93, 184, 216, 34];
    ip.dst = [10, 0, 0, 2];
    let tcp = dis
        .tcp
        .as_mut()
        .expect("tcp");
    tcp.seq = seq;
    tcp.ack = ack;
    tcp.flags = flags;
    zapret_rs::packet::reconstruct_packet(&dis, &ReconstructOptions::default()).expect("srv pkt")
}

/// Constructs a custom outgoing IPv4/TCP wire packet.
fn build_cli_tcp4(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8>
{
    let mut dis = dissect_packet(&common::build_ipv4_tcp(sport, dport, payload), payload.is_empty());
    let tcp = dis
        .tcp
        .as_mut()
        .expect("tcp");
    tcp.seq = seq;
    tcp.ack = ack;
    tcp.flags = flags;
    reconstruct_packet(&dis, &ReconstructOptions::default()).expect("cli pkt")
}

/// Runs the `-5` / `+5` SYN + SYN+ACK handshake expected by `tls_rec_split` and verifies seq/ack shifts.
fn run_rec_split_handshake(eng: &DesyncEngine, sport: u16)
{
    let syn = build_cli_tcp4(sport, 443, 1000, 0, TH_SYN, &[]);
    let Decision::Replace(syn_mod) = eng.process_packet(&out_pkt(1, &syn))
    else
    {
        panic!("SYN must be modified by tls_rec_split");
    };
    assert_eq!(
        dissect_packet(&syn_mod, true)
            .tcp
            .expect("tcp")
            .seq,
        995
    );

    let syn_ack = build_srv_to_cli_tcp4(sport, 2000, 996, TH_SYN | TH_ACK, &[]);
    let Decision::Replace(sa_mod) = eng.process_packet(&QueuedPacket {
        packet_id: 2,
        mark: 0,
        ifin: Some("eth0"),
        ifout: None,
        payload: &syn_ack,
    })
    else
    {
        panic!("SYN+ACK must restore client ack offset");
    };
    assert_eq!(
        dissect_packet(&sa_mod, true)
            .tcp
            .expect("tcp")
            .ack,
        1001
    );
}

/// Verifies split ClientHello record headers reconstruct the original handshake body verbatim.
fn assert_split_tls_records(payload: &[u8], orig_ch: &[u8])
{
    assert_eq!(payload[0], 0x16);
    assert_eq!(&payload[1..3], &orig_ch[1..3]);
    let len1 = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    assert!(len1 > 10 && 5 + len1 + 5 < payload.len());
    let off2 = 5 + len1;
    assert_eq!(payload[off2], 0x16);
    assert_eq!(&payload[off2 + 1..off2 + 3], &orig_ch[1..3]);
    let len2 = u16::from_be_bytes([payload[off2 + 3], payload[off2 + 4]]) as usize;
    assert_eq!(5 + len1 + 5 + len2, payload.len());
    let mut merged_body = Vec::with_capacity(len1 + len2);
    merged_body.extend_from_slice(&payload[5..off2]);
    merged_body.extend_from_slice(&payload[off2 + 5..]);
    assert_eq!(merged_body.as_slice(), &orig_ch[5..]);
}

/// Verifies `tls_rec_split` shifts handshake seq/ack by 5, splits ClientHello into two valid `0x16` records,
/// and leaves post-ClientHello application sequence numbers aligned.
#[test]
fn tls_rec_split_fragments_client_hello_and_preserves_seq_alignment()
{
    let toml = r#"
lua_init = ["zapret-lib.lua", "zapret-antidpi.lua"]
[[profiles]]
filter_tcp = ["443"]
filter_l7 = ["unknown", "tls"]
[[profiles.actions]]
func = "tls_rec_split"
in_range = "-s1"
out_range = "a"
args = { pos = "midsld" }
"#;
    let (eng, cap) = engine_with_capture(toml);
    let ch = include_bytes!("fixtures/fake/tls_clienthello_www_google_com.bin");
    run_rec_split_handshake(&eng, 51001);

    // Outgoing bare ACK (seq=1001) -> rewritten to seq=996.
    let bare_ack = build_cli_tcp4(51001, 443, 1001, 2001, TH_ACK, &[]);
    let Decision::Replace(ack_mod) = eng.process_packet(&out_pkt(3, &bare_ack))
    else
    {
        panic!("bare ACK must shift seq by -5");
    };
    assert_eq!(
        dissect_packet(&ack_mod, true)
            .tcp
            .expect("tcp")
            .seq,
        996
    );

    // Outgoing ClientHello (seq=1001, len=ch.len()) -> dropped original, injected 1 packet of length ch.len()+5 at seq=996.
    let ch_pkt = build_cli_tcp4(51001, 443, 1001, 2001, TH_ACK | TH_PUSH, ch);
    assert_eq!(eng.process_packet(&out_pkt(4, &ch_pkt)), Decision::Drop);

    let pkts = &cap
        .borrow()
        .packets;
    assert_eq!(pkts.len(), 1);
    let wire_dis = dissect_packet(&pkts[0].data, false);
    let tcp = wire_dis
        .tcp
        .expect("tcp");
    let payload = wire_dis
        .payload
        .expect("payload");
    assert_eq!(tcp.seq, 996);
    assert_eq!(payload.len(), ch.len() + 5);
    assert_eq!(tcp.seq + payload.len() as u32, 1001 + ch.len() as u32);
    assert_split_tls_records(&payload, ch);

    // Subsequent post-ClientHello outgoing packet at seq = 1001 + ch.len() passes unmodified.
    let next_pkt = build_cli_tcp4(
        51001,
        443,
        1001 + ch.len() as u32,
        2001,
        TH_ACK | TH_PUSH,
        b"\x17\x03\x03\x00\x05hello",
    );
    assert_eq!(eng.process_packet(&out_pkt(5, &next_pkt)), Decision::Pass);
}

/// Verifies `tls_rec_split` with `disorder = true` sends the second TLS record before the first at aligned seq numbers.
#[test]
fn tls_rec_split_disorder_emits_reversed_aligned_segments()
{
    let toml = r#"
lua_init = ["zapret-lib.lua", "zapret-antidpi.lua"]
[[profiles]]
filter_tcp = ["443"]
[[profiles.actions]]
func = "tls_rec_split"
in_range = "-s1"
out_range = "a"
args = { pos = "midsld", disorder = true }
"#;
    let (eng, cap) = engine_with_capture(toml);
    let ch = include_bytes!("fixtures/fake/tls_clienthello_www_google_com.bin");
    run_rec_split_handshake(&eng, 51002);

    let ch_pkt = build_cli_tcp4(51002, 443, 1001, 2001, TH_ACK | TH_PUSH, ch);
    assert_eq!(eng.process_packet(&out_pkt(3, &ch_pkt)), Decision::Drop);

    let pkts = &cap
        .borrow()
        .packets;
    assert_eq!(pkts.len(), 2);
    let d_second = dissect_packet(&pkts[0].data, false);
    let d_first = dissect_packet(&pkts[1].data, false);
    let seq_first = d_first
        .tcp
        .as_ref()
        .expect("first tcp")
        .seq;
    let seq_second = d_second
        .tcp
        .as_ref()
        .expect("second tcp")
        .seq;
    let len_first = d_first
        .payload
        .as_ref()
        .expect("p1")
        .len() as u32;
    let len_second = d_second
        .payload
        .as_ref()
        .expect("p2")
        .len() as u32;
    assert_eq!(seq_first, 996);
    assert_eq!(seq_second, seq_first + len_first);
    assert_eq!(seq_second + len_second, 1001 + ch.len() as u32);
}

/// Runs a minimal TCPv4 SYN / SYN+ACK / HTTP-req sequence and returns `(cli_port, req_end_seq)`.
fn send_http_flow_prefix(eng: &DesyncEngine, sport: u16, pid_base: u32) -> u32
{
    let syn_base = common::build_ipv4_tcp(sport, 80, &[]);
    let mut dis_syn = dissect_packet(&syn_base, true);
    dis_syn
        .tcp
        .as_mut()
        .expect("tcp")
        .flags = TH_SYN;
    let syn = reconstruct_packet(&dis_syn, &ReconstructOptions::default()).expect("syn");
    assert_eq!(eng.process_packet(&out_pkt(pid_base, &syn)), Decision::Pass);

    let sa = build_srv_to_cli_tcp4(sport, 2000, 1001, TH_SYN | TH_ACK, &[]);
    let mut sa_dis = dissect_packet(&sa, true);
    sa_dis
        .tcp
        .as_mut()
        .expect("tcp")
        .s_port = 80;
    let sa_wire = reconstruct_packet(&sa_dis, &ReconstructOptions::default()).expect("sa");
    assert_eq!(
        eng.process_packet(&QueuedPacket {
            packet_id: pid_base + 1,
            mark: 0,
            ifin: Some("eth0"),
            ifout: None,
            payload: &sa_wire,
        }),
        Decision::Pass
    );

    let req_bytes = b"GET / HTTP/1.1\r\nHost: fin.example\r\n\r\n";
    let req_base = common::build_ipv4_tcp(sport, 80, req_bytes);
    let mut dis_req = dissect_packet(&req_base, false);
    let tcp = dis_req
        .tcp
        .as_mut()
        .expect("tcp");
    tcp.seq = 1001;
    tcp.ack = 2001;
    tcp.flags = TH_ACK | TH_PUSH;
    let req_wire = reconstruct_packet(&dis_req, &ReconstructOptions::default()).expect("req");
    assert_eq!(eng.process_packet(&out_pkt(pid_base + 2, &req_wire)), Decision::Pass);
    1001 + req_bytes.len() as u32
}

/// Verifies `standard_failure_detector` triggers `circular` rotation on empty incoming `TH_FIN`
/// after request bytes, while legitimate `FIN` carrying/following server payload does not rotate.
#[test]
fn zapret_auto_rotates_on_empty_fin_and_ignores_fin_after_server_data()
{
    let toml = r#"
lua_init = [
  "zapret-lib.lua",
  "zapret-auto.lua",
  { inline = "strat_log = {}\nfunction record_strat(ctx, desync)\n  table.insert(strat_log, desync.arg.strategy)\n  return VERDICT_PASS\nend" },
]
[[profiles]]
filter_tcp = ["80"]
[[profiles.actions]]
func = "circular"
in_range = "a"
out_range = "a"
args = { fails = 1, cooldown = 60 }
[[profiles.actions]]
func = "record_strat"
payload = ["http_req"]
out_range = "a"
args = { strategy = "1" }
[[profiles.actions]]
func = "record_strat"
payload = ["http_req"]
out_range = "a"
args = { strategy = "2" }
"#;
    let (eng, _) = engine_with_capture(toml);

    // Flow 1: legitimate server response followed by FIN must keep strategy 1.
    let end1 = send_http_flow_prefix(&eng, 52001, 10);
    let ok_resp = build_srv_to_cli_tcp4(
        52001,
        2001,
        end1,
        TH_ACK | TH_PUSH,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    let mut ok_dis = dissect_packet(&ok_resp, false);
    ok_dis
        .tcp
        .as_mut()
        .expect("tcp")
        .s_port = 80;
    let ok_wire = reconstruct_packet(&ok_dis, &ReconstructOptions::default()).expect("resp");
    assert_eq!(
        eng.process_packet(&QueuedPacket {
            packet_id: 13,
            mark: 0,
            ifin: Some("eth0"),
            ifout: None,
            payload: &ok_wire,
        }),
        Decision::Pass
    );
    let fin_after = build_srv_to_cli_tcp4(52001, 2040, end1, TH_FIN | TH_ACK, &[]);
    let mut fin_dis = dissect_packet(&fin_after, true);
    fin_dis
        .tcp
        .as_mut()
        .expect("tcp")
        .s_port = 80;
    let fin_after_wire = reconstruct_packet(&fin_dis, &ReconstructOptions::default()).expect("fin_after");
    assert_eq!(
        eng.process_packet(&QueuedPacket {
            packet_id: 14,
            mark: 0,
            ifin: Some("eth0"),
            ifout: None,
            payload: &fin_after_wire,
        }),
        Decision::Pass
    );

    // Flow 2: uses strategy 1, then receives empty FIN before any server payload -> rotates to 2.
    let end2 = send_http_flow_prefix(&eng, 52002, 20);
    let empty_fin = build_srv_to_cli_tcp4(52002, 2001, end2, TH_FIN | TH_ACK, &[]);
    let mut ef_dis = dissect_packet(&empty_fin, true);
    ef_dis
        .tcp
        .as_mut()
        .expect("tcp")
        .s_port = 80;
    let ef_wire = reconstruct_packet(&ef_dis, &ReconstructOptions::default()).expect("empty_fin");
    assert_eq!(
        eng.process_packet(&QueuedPacket {
            packet_id: 24,
            mark: 0,
            ifin: Some("eth0"),
            ifout: None,
            payload: &ef_wire,
        }),
        Decision::Pass
    );

    // Flow 3: must observe rotated strategy 2.
    send_http_flow_prefix(&eng, 52003, 30);

    let log: Vec<String> = eng
        .runtime()
        .lua()
        .load("return strat_log")
        .eval()
        .expect("strat_log");
    assert_eq!(log, vec!["1", "1", "2"]);
}

/// Verifies multi-segment ClientHello replay under `tls_rec_split` transmits split records once and drops piece 2.
#[test]
fn tls_rec_split_drops_multi_segment_replayed_client_hello()
{
    let toml = r#"
lua_init = ["zapret-lib.lua", "zapret-antidpi.lua"]
[[profiles]]
filter_tcp = ["443"]
filter_l7 = ["unknown", "tls"]
[[profiles.actions]]
func = "tls_rec_split"
in_range = "-s1"
out_range = "a"
args = { pos = "midsld" }
"#;
    let (eng, cap) = engine_with_capture(toml);
    let ch = include_bytes!("fixtures/fake/tls_clienthello_www_google_com.bin");
    let mid = 40;
    let (seg1, seg2) = ch.split_at(mid);
    run_rec_split_handshake(&eng, 51003);

    // Segment 1 of split ClientHello is queued in TCP reassembly and held (`Decision::Drop`).
    let pkt1 = build_cli_tcp4(51003, 443, 1001, 2001, TH_ACK | TH_PUSH, seg1);
    assert_eq!(eng.process_packet(&out_pkt(3, &pkt1)), Decision::Drop);
    assert!(
        cap.borrow()
            .packets
            .is_empty()
    );

    // Segment 2 completes reassembly: piece 1 sends split records at seq=996 and piece 2 must be dropped (not leaked).
    let pkt2 = build_cli_tcp4(51003, 443, 1001 + mid as u32, 2001, TH_ACK | TH_PUSH, seg2);
    assert_eq!(eng.process_packet(&out_pkt(4, &pkt2)), Decision::Drop);

    let pkts = &cap
        .borrow()
        .packets;
    assert_eq!(pkts.len(), 1, "segment 2 must be dropped instead of re-emitted: got {}", pkts.len());
    let wire_dis = dissect_packet(&pkts[0].data, false);
    let tcp = wire_dis
        .tcp
        .expect("tcp");
    let payload = wire_dis
        .payload
        .expect("payload");
    assert_eq!(tcp.seq, 996);
    assert_split_tls_records(&payload, ch);

    // Subsequent application packet passes unmodified after instance cutoff on `replay_piece_last`.
    let next_pkt = build_cli_tcp4(
        51003,
        443,
        1001 + ch.len() as u32,
        2001,
        TH_ACK | TH_PUSH,
        b"\x17\x03\x03\x00\x05hello",
    );
    assert_eq!(eng.process_packet(&out_pkt(5, &next_pkt)), Decision::Pass);
}

/// Verifies `standard_failure_detector` handles `http_reply` redirects cleanly when `ctrack_disable = true`.
#[test]
fn standard_failure_detector_tolerates_nil_track_on_http_reply()
{
    let toml = r#"
ctrack_disable = true
lua_init = ["zapret-lib.lua", "zapret-auto.lua"]
[[profiles]]
filter_tcp = ["80"]
[[profiles.actions]]
func = "circular"
in_range = "a"
"#;
    let (eng, _) = engine_with_capture(toml);
    let ok: bool = eng
        .runtime()
        .lua()
        .load(
            r#"
local triggered = standard_failure_detector({
    outgoing = false,
    l7payload = "http_reply",
    track = nil,
    arg = {},
    dis = {
        tcp = { th_flags = TH_ACK + TH_PUSH, th_seq = 1, th_ack = 1 },
        payload = "HTTP/1.1 302 Found\r\nLocation: http://block.example/\r\n\r\n"
    }
}, {})
return triggered == false
"#,
        )
        .eval()
        .expect("standard_failure_detector runs cleanly without track");
    assert!(ok);
}
