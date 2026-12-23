//! Autohostlist TCP/UDP failure triggers, fail-pool promotion, and synthetic RST injection.

/// Interior mutability for safely dropping `CtrackEntry` borrows prior to raw packet emission.
use std::cell::RefCell;
/// Destination IP address forwarded to optional background confirmation probes.
use std::net::IpAddr;
/// Optional path to `--hostlist-auto-debug`.
use std::path::Path;
/// Single-thread reference counting for shared [`CtrackEntry`] and [`PacketSender`] handles.
use std::rc::Rc;

/// Profile thresholds, L7 protocol identifiers attached to failure entries.
use crate::config::{DesyncProfile, L7Payload, L7Proto};
/// Conntrack entry and frozen position snapshots checked by failure heuristics.
use crate::conntrack::{CtrackEntry, CtrackPositions};
/// Non-blocking background active DPI confirmation worker and request payload.
use crate::desync::auto_confirm::{AutoConfirmRequest, AutoConfirmWorker};
/// Shared runtime profile state holding fail counters and writable autolist handle.
use crate::desync::profile_state::ProfileRuntime;
/// Source/destination IP extraction shared with `verdict`.
use crate::desync::verdict::extract_endpoint_ip;
/// Autohostlist failure counters, settings, trigger predicates, and self-append helpers.
use crate::lists::{
    AutoHostlistAction, AutoHostlistRecordCtx, AutoHostlistSettings, check_tcp_incoming_trigger_reason,
    check_tcp_retrans_trigger, check_udp_trigger, record_autohost_failure_with_reason,
    reset_autohost_failure,
};
/// TCP protocol number, header base size, and `TH_RST` control flag constant.
use crate::packet::constants::{IPPROTO_TCP, TCP_BASE_LEN, TH_RST};
/// Wire header structs, packet views, and serializer used for synthetic TCP RST generation.
use crate::packet::{
    DissectedPacket, DissectedPacketView, Ipv4Header, Ipv6Header, ReconstructOptions, TcpHeader,
    reconstruct_packet,
};
/// Abstract raw packet sender injecting synthetic `TH_RST` frames on retrans fail.
use crate::rawsend::PacketSender;
/// Boottime monotonic seconds clock for autohostlist sliding windows.
use crate::timer::boottime_secs;

/// Synthesizes a swapped header-only TCP RST response for retrans-threshold teardown (`auto_hostlist_retrans`).
pub(crate) fn build_retrans_rst_packet(
    dis: &DissectedPacketView<'_>,
    server_winsize: u16,
    server_ip6flow: u32,
) -> Option<Vec<u8>>
{
    let tcp = dis.tcp?;
    let rst_tcp = TcpHeader {
        s_port: tcp.d_port,
        d_port: tcp.s_port,
        seq: tcp.ack,
        ack: tcp.seq,
        reserved: tcp.reserved,
        data_offset: (TCP_BASE_LEN / 4) as u8,
        flags: TH_RST,
        window: server_winsize,
        checksum: 0,
        urgent_ptr: tcp.urgent_ptr,
        options: Vec::new(),
    };

    let rst_dis = if let Some(ip) = dis.ip
    {
        DissectedPacket {
            ip: Some(Ipv4Header {
                version: ip.version,
                header_len: 5,
                tos: ip.tos,
                total_len: 40,
                id: 0,
                frag_off: ip.frag_off,
                ttl: ip.ttl,
                protocol: IPPROTO_TCP,
                checksum: 0,
                src: ip.dst,
                dst: ip.src,
                options: Vec::new(),
            }),
            tcp: Some(rst_tcp),
            ..DissectedPacket::default()
        }
    }
    else
    {
        let ip6 = dis.ip6?;
        DissectedPacket {
            ip6: Some(Ipv6Header {
                flow: if server_ip6flow != 0 { server_ip6flow } else { 0x6000_0000 },
                payload_len: Some(TCP_BASE_LEN as u16),
                next_header: IPPROTO_TCP,
                hop_limit: ip6.hop_limit,
                src: ip6.dst,
                dst: ip6.src,
                exthdr: Vec::new(),
            }),
            tcp: Some(rst_tcp),
            ..DissectedPacket::default()
        }
    };

    reconstruct_packet(&rst_dis, &ReconstructOptions::default()).ok()
}

/// Shared profile target and diagnostic metadata passed into autohostlist failure handlers.
pub(crate) struct AutohostFailTarget<'a>
{
    /// Zero-based index into engine `profiles`/`profile_runtimes`.
    pub(crate) profile_slot: usize,
    /// Active desync profile owning the autohostlist thresholds and name.
    pub(crate) profile: &'a DesyncProfile,
    /// Profile runtime holding failure counters and writable autohostlist handle.
    pub(crate) runtime: &'a ProfileRuntime,
    /// Server-mode direction flag (`--server`, disables client autohostlist detection).
    pub(crate) server: bool,
    /// Formatted `client_ip:client_port` string written into debug log entries.
    pub(crate) client_label: &'a str,
    /// Optional path to `--hostlist-auto-debug`.
    pub(crate) debug_log: Option<&'a Path>,
    /// Remote destination endpoint passed to `auto_confirm` when enabled on the profile.
    pub(crate) target_endpoint: (IpAddr, u16),
    /// Optional background active confirmation worker owned by `DesyncEngine`.
    pub(crate) auto_confirm: Option<&'a AutoConfirmWorker>,
}

/// Applies the `Option<bool>` trigger outcome from any TCP/UDP failure detector to `target`.
fn apply_autohost_outcome(
    target: &AutohostFailTarget<'_>,
    hostname: Option<&str>,
    host_is_ip: bool,
    l7proto: L7Proto,
    trigger: Option<bool>,
    reason: Option<&str>,
)
{
    let (Some(host), Some(is_fail)) = (hostname, trigger)
    else
    {
        return;
    };
    if is_fail
    {
        record_profile_failure(target, host, host_is_ip, l7proto, reason);
    }
    else
    {
        reset_profile_failure(target, host, l7proto);
    }
}

/// Handles outgoing TCP retransmission failure checks, optional RST injection, and autohostlist recording.
pub(crate) fn handle_tcp_retrans_fail(
    ctrack: Option<&Rc<RefCell<CtrackEntry>>>,
    dis: &DissectedPacketView<'_>,
    target: Option<&AutohostFailTarget<'_>>,
    ifin: Option<&str>,
    sender: &Rc<RefCell<dyn PacketSender>>,
)
{
    let (Some(entry_rc), Some(tgt)) = (ctrack, target)
    else
    {
        return;
    };
    if tgt.server
        || tgt
            .runtime
            .autolist
            .is_none()
    {
        return;
    }

    /// Snapshot of tracked connection fields read under the `CtrackEntry` borrow for retrans handling.
    struct RetransFailSnapshot
    {
        /// Retransmission trigger outcome (`Some(true)` = failed, `Some(false)` = reset/ignored).
        trigger: Option<bool>,
        /// Tracked hostname when `trigger` fired.
        hostname: Option<String>,
        /// Whether `hostname` is an IP literal.
        host_is_ip: bool,
        /// Tracked L7 protocol.
        l7proto: L7Proto,
        /// Last server TCP window size for synthetic RST construction.
        winsize: u16,
        /// Last server IPv6 flow label for synthetic RST construction.
        ip6flow: u32,
        /// Client destination IP for synthetic RST delivery.
        client_ip: Option<IpAddr>,
    }

    let snap = {
        let mut entry = entry_rc.borrow_mut();
        let trigger = check_tcp_retrans_trigger(
            &mut entry,
            &tgt.profile
                .lists
                .hostlist_auto_settings,
        );
        RetransFailSnapshot {
            trigger,
            hostname: trigger
                .is_some()
                .then(|| {
                    entry
                        .hostname
                        .clone()
                })
                .flatten(),
            host_is_ip: entry.hostname_is_ip,
            l7proto: entry.l7proto,
            winsize: entry
                .pos
                .server
                .winsize,
            ip6flow: entry
                .pos
                .server
                .ip6flow,
            client_ip: extract_endpoint_ip(dis, true),
        }
    };

    if snap.trigger == Some(true)
        && tgt
            .profile
            .lists
            .hostlist_auto_settings
            .retrans_reset
        && let (Some(dst_ip), Some(rst_pkt)) =
            (snap.client_ip, build_retrans_rst_packet(dis, snap.winsize, snap.ip6flow))
    {
        let _ = sender
            .borrow_mut()
            .send(dst_ip, 0, ifin, &rst_pkt);
    }

    let reason = (snap.trigger == Some(true)
        && tgt
            .debug_log
            .is_some())
    .then(|| {
        let thr = tgt
            .profile
            .lists
            .hostlist_auto_settings
            .retrans_threshold;
        format!("retrans threshold reached ({thr}/{thr})")
    });
    apply_autohost_outcome(
        tgt,
        snap.hostname
            .as_deref(),
        snap.host_is_ip,
        snap.l7proto,
        snap.trigger,
        reason.as_deref(),
    );
}

/// Evaluates incoming server TCP RST / HTTP 302-307 redirect failure triggers (`dpi_desync_tcp_packet_play`).
/// Evaluates `eval` under the tracked `CtrackEntry` borrow when an autohostlist target is active.
fn run_autohost_check<F>(
    ctrack: Option<&Rc<RefCell<CtrackEntry>>>,
    target: Option<&AutohostFailTarget<'_>>,
    eval: F,
) where
    F: FnOnce(&mut CtrackEntry, &AutoHostlistSettings, bool) -> (Option<bool>, Option<String>),
{
    let (Some(entry_rc), Some(tgt)) = (ctrack, target)
    else
    {
        return;
    };
    if tgt.server
        || tgt
            .runtime
            .autolist
            .is_none()
    {
        return;
    }
    let want_reason = tgt
        .debug_log
        .is_some();
    let (trigger, reason, hostname, host_is_ip, l7proto) = {
        let mut entry = entry_rc.borrow_mut();
        let (trigger, reason) = eval(
            &mut entry,
            &tgt.profile
                .lists
                .hostlist_auto_settings,
            want_reason,
        );
        (
            trigger,
            reason,
            trigger
                .is_some()
                .then(|| {
                    entry
                        .hostname
                        .clone()
                })
                .flatten(),
            entry.hostname_is_ip,
            entry.l7proto,
        )
    };
    apply_autohost_outcome(tgt, hostname.as_deref(), host_is_ip, l7proto, trigger, reason.as_deref());
}

/// Evaluates incoming server->client TCP packets for DPI failure triggers and promotes failing hosts.
pub(crate) fn handle_tcp_incoming_fail(
    ctrack: Option<&Rc<RefCell<CtrackEntry>>>,
    dis: &DissectedPacketView<'_>,
    l7payload: L7Payload,
    target: Option<&AutohostFailTarget<'_>>,
)
{
    let Some(tcp) = dis.tcp
    else
    {
        return;
    };
    let payload_opt = (!dis
        .payload
        .is_empty())
    .then_some(dis.payload);
    run_autohost_check(
        ctrack,
        target,
        |entry, settings, want_reason| match check_tcp_incoming_trigger_reason(
            entry,
            tcp.flags,
            payload_opt,
            l7payload,
            settings,
        )
        {
            Some(Err(reason)) => (Some(true), want_reason.then(|| reason.format_debug())),
            Some(Ok(())) => (Some(false), None),
            None => (None, None),
        },
    );
}

/// Evaluates unidirectional UDP packet thresholds for autohostlist promotion (`process_udp_fail`).
pub(crate) fn handle_udp_fail(
    ctrack: Option<&Rc<RefCell<CtrackEntry>>>,
    tpos_override: Option<&CtrackPositions>,
    target: Option<&AutohostFailTarget<'_>>,
)
{
    run_autohost_check(ctrack, target, |entry, settings, want_reason| {
        let snapshot = tpos_override
            .copied()
            .unwrap_or(entry.pos);
        let outcome = check_udp_trigger(entry, &snapshot, settings);
        let reason = (outcome == Some(true) && want_reason).then(|| {
            format!(
                "udp_in {}<={} udp_out {}>={}",
                snapshot
                    .server
                    .pcounter,
                settings.udp_in,
                snapshot
                    .client
                    .pcounter,
                settings.udp_out
            )
        });
        (outcome, reason)
    });
}

/// Records an autohostlist failure against `target` and promotes `host` when threshold is reached.
fn record_profile_failure(
    target: &AutohostFailTarget<'_>,
    host: &str,
    host_is_ip: bool,
    l7proto: L7Proto,
    reason: Option<&str>,
)
{
    let Some(autolist_file) = &target
        .runtime
        .autolist
    else
    {
        return;
    };
    let mut pool = target
        .runtime
        .fail_pool
        .borrow_mut();
    let mut ctx = AutoHostlistRecordCtx {
        settings: &target
            .profile
            .lists
            .hostlist_auto_settings,
        fail_pool: &mut pool,
        hostlists: &target
            .runtime
            .hostlists,
        autolist_file,
        debug_log: target.debug_log,
        profile_n: target
            .profile
            .index,
        profile_name: target
            .profile
            .name
            .as_deref()
            .unwrap_or("noname"),
        client_label: target.client_label,
        l7proto,
        now_sec: boottime_secs(),
    };
    let action = record_autohost_failure_with_reason(&mut ctx, host, host_is_ip, reason);
    if matches!(action, AutoHostlistAction::FailCounted(_))
        && target
            .profile
            .lists
            .hostlist_auto_settings
            .confirm_block
        && let Some(confirm) = target.auto_confirm
    {
        confirm.try_submit(AutoConfirmRequest {
            profile_slot: target.profile_slot,
            profile_index: target
                .profile
                .index,
            host: host.to_owned(),
            host_is_ip,
            dst_ip: target
                .target_endpoint
                .0,
            dst_port: target
                .target_endpoint
                .1,
            l7proto,
        });
    }
}

/// Clears any active autohostlist fail counter for `host` after healthy response traffic.
fn reset_profile_failure(target: &AutohostFailTarget<'_>, host: &str, l7proto: L7Proto)
{
    let mut pool = target
        .runtime
        .fail_pool
        .borrow_mut();
    let _ = reset_autohost_failure(
        &mut pool,
        host,
        target.debug_log,
        target
            .profile
            .index,
        target
            .profile
            .name
            .as_deref()
            .unwrap_or("noname"),
        target.client_label,
        l7proto,
    );
}
