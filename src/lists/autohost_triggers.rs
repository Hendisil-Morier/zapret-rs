//! TCP/UDP connection failure and DPI-interception triggers for autohostlist discovery.

/// Conntrack flow, directional position, and retransmission-sentinel types.
use crate::conntrack::{ConnState, CtrackEntry, CtrackPosition, CtrackPositions, RETRANS_COUNTER_STOP};
/// Per-profile autohostlist thresholds evaluated against active connections.
use crate::lists::autohostlist::AutoHostlistSettings;
/// TCP protocol and header flag constants (`IPPROTO_TCP`, `TH_FIN`, `TH_RST`, `TH_SYN`).
use crate::packet::constants::{IPPROTO_TCP, TH_FIN, TH_RST, TH_SYN};
/// L7 tags, HTTP DPI-block detector, and TLS unencrypted fatal Alert detector.
use crate::protocol::{L7Payload, L7Proto, http_reply_looks_like_dpi_block, is_tls_fatal_alert};

/// Returns `true` when wrapping 32-bit sequence `s` lies in `[s1, s2]` (`seq_within` in `helpers.c`).
pub const fn seq_within(s: u32, s1: u32, s2: u32) -> bool
{
    (s2 >= s1 && s >= s1 && s <= s2) || (s2 < s1 && (s <= s2 || s >= s1))
}

/// Returns `true` when the latest outgoing TCP segment overlaps previously sent data (`is_retransmission`).
pub const fn is_tcp_retransmission(pos: &CtrackPosition) -> bool
{
    pos.is_retransmission()
}

/// Evaluates an outgoing payload segment for TCP retransmission failures (`auto_hostlist_retrans`).
pub fn check_tcp_retrans_trigger(entry: &mut CtrackEntry, settings: &AutoHostlistSettings) -> Option<bool>
{
    if !entry.hostname_ah_check
        || entry.failure_detect_finalized
        || entry.req_retrans_counter == RETRANS_COUNTER_STOP
    {
        return None;
    }

    if entry
        .pos
        .ipproto
        == IPPROTO_TCP
        && entry.pos.state != ConnState::Syn
    {
        let client = &entry
            .pos
            .client;
        if entry.server_hello_seen && !is_tcp_retransmission(client)
        {
            entry.failure_detect_finalized = true;
            entry.req_retrans_counter = RETRANS_COUNTER_STOP;
            return Some(false);
        }
        let max_seq = client
            .seq0
            .wrapping_add(settings.retrans_maxseq);
        if !seq_within(client.seq_last, client.seq0, max_seq)
        {
            entry.failure_detect_finalized = true;
            entry.req_retrans_counter = RETRANS_COUNTER_STOP;
            return Some(false);
        }
        if !is_tcp_retransmission(client)
        {
            return None;
        }
    }

    entry.req_retrans_counter = entry
        .req_retrans_counter
        .saturating_add(1);
    if entry.req_retrans_counter >= settings.retrans_threshold
    {
        entry.req_retrans_counter = RETRANS_COUNTER_STOP;
        entry.failure_detect_finalized = true;
        return Some(true);
    }
    None
}

/// Specific wire condition that caused [`check_tcp_incoming_trigger_reason`] to declare a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpIncomingFailReason
{
    /// Server or DPI sent `TH_RST` at relative server sequence `rseq`.
    Rst
    {
        /// Relative server sequence offset (`seq_last - seq0`).
        rseq: u32,
    },
    /// Plaintext TLS fatal Alert record arrived at relative server sequence `rseq`.
    TlsFatalAlert
    {
        /// Relative server sequence offset (`seq_last - seq0`).
        rseq: u32,
    },
    /// HTTP DPI block or cross-domain redirect arrived at relative server sequence `rseq`.
    HttpDpiBlock
    {
        /// Relative server sequence offset (`seq_last - seq0`).
        rseq: u32,
    },
    /// Server closed with `TH_FIN` at relative server sequence `rseq` before sending L7 payload bytes.
    EarlyFin
    {
        /// Relative server sequence offset (`seq_last - seq0`).
        rseq: u32,
    },
}

impl TcpIncomingFailReason
{
    /// Formats the diagnostic summary string written to `--hostlist-auto-debug`.
    pub fn format_debug(self) -> String
    {
        match self
        {
            Self::Rst { rseq } => format!("rseq {rseq} : incoming RST"),
            Self::TlsFatalAlert { rseq } => format!("rseq {rseq} : incoming TLS fatal alert"),
            Self::HttpDpiBlock { rseq } => format!("rseq {rseq} : redirect to another domain"),
            Self::EarlyFin { rseq } => format!("rseq {rseq} : incoming early FIN"),
        }
    }
}

/// Checks non-RST incoming server segments within `incoming_maxseq` for TLS alert, HTTP block, or early FIN.
fn classify_incoming_l7_fail(
    entry: &CtrackEntry,
    tcp_flags: u8,
    payload: Option<&[u8]>,
    l7payload: L7Payload,
    rseq: u32,
) -> Option<TcpIncomingFailReason>
{
    if payload.is_some_and(is_tls_fatal_alert)
    {
        return Some(TcpIncomingFailReason::TlsFatalAlert { rseq });
    }
    if l7payload == L7Payload::HttpReply
        && let (Some(data), Some(host)) = (
            payload,
            entry
                .hostname
                .as_deref(),
        )
        && !data.is_empty()
        && http_reply_looks_like_dpi_block(data, host, entry.hostname_is_ip)
    {
        return Some(TcpIncomingFailReason::HttpDpiBlock { rseq });
    }
    let is_early_fin = (tcp_flags & TH_FIN) != 0
        && payload.is_none_or(<[u8]>::is_empty)
        && entry
            .pos
            .server
            .pdcounter
            == 0
        && entry
            .pos
            .client
            .pdcounter
            > 0
        && matches!(entry.l7proto, L7Proto::Tls | L7Proto::Http);
    is_early_fin.then_some(TcpIncomingFailReason::EarlyFin { rseq })
}

/// Evaluates an incoming server TCP segment and returns `Some(Err(reason))` on DPI failure,
/// `Some(Ok(()))` once `incoming_maxseq` is exceeded cleanly, or `None` when undecided.
pub fn check_tcp_incoming_trigger_reason(
    entry: &mut CtrackEntry,
    tcp_flags: u8,
    payload: Option<&[u8]>,
    l7payload: L7Payload,
    settings: &AutoHostlistSettings,
) -> Option<Result<(), TcpIncomingFailReason>>
{
    if l7payload == L7Payload::TlsServerHello
    {
        entry.server_hello_seen = true;
    }
    if !entry.hostname_ah_check || entry.failure_detect_finalized || settings.incoming_maxseq == 0
    {
        return None;
    }
    if (tcp_flags & TH_SYN) != 0
    {
        return None;
    }
    if entry.client_closed
    {
        entry.failure_detect_finalized = true;
        return None;
    }

    let server = &entry
        .pos
        .server;
    let rseq = server
        .seq_last
        .wrapping_sub(server.seq0);
    let max_seq = server
        .seq0
        .wrapping_add(settings.incoming_maxseq);

    // Forged DPI RST packets sometimes carry `seq == server.seq0` (`rseq == 0`); inspect RST before the `rseq == 0` skip.
    if (tcp_flags & TH_RST) != 0
    {
        entry.failure_detect_finalized = true;
        return seq_within(server.seq_last, server.seq0, max_seq)
            .then_some(Err(TcpIncomingFailReason::Rst { rseq }))
            .or(Some(Ok(())));
    }
    if rseq == 0
    {
        return None;
    }
    if !seq_within(
        server.seq_last,
        server
            .seq0
            .wrapping_add(1),
        max_seq,
    )
    {
        entry.failure_detect_finalized = true;
        return Some(Ok(()));
    }

    let reason = classify_incoming_l7_fail(entry, tcp_flags, payload, l7payload, rseq)?;
    entry.failure_detect_finalized = true;
    Some(Err(reason))
}

/// Evaluates an incoming server TCP segment for RST, TLS fatal Alert, premature FIN, or HTTP DPI block pages.
pub fn check_tcp_incoming_trigger(
    entry: &mut CtrackEntry,
    tcp_flags: u8,
    payload: Option<&[u8]>,
    l7payload: L7Payload,
    settings: &AutoHostlistSettings,
) -> Option<bool>
{
    check_tcp_incoming_trigger_reason(entry, tcp_flags, payload, l7payload, settings).map(|res| res.is_err())
}

/// Evaluates UDP packet counters for unidirectional client stalls vs server replies (`process_udp_fail`).
pub fn check_udp_trigger(
    entry: &mut CtrackEntry,
    tpos: &CtrackPositions,
    settings: &AutoHostlistSettings,
) -> Option<bool>
{
    if entry
        .hostname
        .is_none()
        || !entry.hostname_ah_check
        || entry.failure_detect_finalized
        || settings.udp_out == 0
    {
        return None;
    }
    if tpos
        .server
        .pcounter
        > settings.udp_in
    {
        entry.failure_detect_finalized = true;
        Some(false)
    }
    else if tpos
        .client
        .pcounter
        >= settings.udp_out
    {
        entry.failure_detect_finalized = true;
        Some(true)
    }
    else
    {
        None
    }
}
