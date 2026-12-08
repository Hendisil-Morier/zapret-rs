//! Per-packet conntrack state transitions and TCP sequence/window tracking helpers.

/// Embedded Lua state reference passed when initializing or reinitializing per-flow tables.
use mlua::Lua;

/// Per-flow tracking record and TCP SYN classification and option helpers.
use crate::conntrack::entry::{CtrackEntry, extract_tcp_mss, extract_tcp_scale, is_tcp_syn, is_tcp_synack};
/// Connection lifecycle state enumeration.
use crate::conntrack::types::ConnState;
/// TCP control flag bitmasks for connection teardown detection.
use crate::packet::constants::{TH_FIN, TH_RST};
/// Parsed TCP option enum and raw SYN scale/MSS fast extractor.
use crate::packet::{TcpOption, extract_raw_tcp_scale_mss};
/// Monotonic boottime `timespec` recorded on flow creation and packet arrival.
use crate::timer::MonotonicTime;

/// Highest signed positive 32-bit sequence delta bit (`2 GiB`) used for wraparound tracking.
const SEQ_MSB_MASK: u32 = 0x8000_0000;

/// Lazy TCP SYN/SYN-ACK option source avoided entirely after `ConnState::Syn`.
#[derive(Clone, Copy)]
pub(crate) enum SynOptions<'a>
{
    /// Pre-parsed `TcpOption` slice from an owned `DissectedPacket`.
    Parsed(&'a [TcpOption]),
    /// Unparsed raw TCP option bytes from a zero-copy `DissectedPacketView`.
    Raw(&'a [u8]),
}

/// Normalized TCP metadata passed into [`feed_packet`].
#[derive(Clone, Copy)]
pub(crate) struct TcpFeedMeta<'a>
{
    /// TCP sequence number.
    pub(crate) seq: u32,
    /// TCP acknowledgment number.
    pub(crate) ack: u32,
    /// Raw TCP flags byte.
    pub(crate) flags: u8,
    /// TCP window size.
    pub(crate) window: u16,
    /// Lazy SYN option slice for scale/MSS extraction.
    pub(crate) syn_opts: SynOptions<'a>,
}

/// Normalized packet metadata shared between owned and zero-copy conntrack feed entrypoints.
#[derive(Clone, Copy)]
pub(crate) struct PacketFeedMeta<'a>
{
    /// Resolved transport protocol number (`IPPROTO_TCP` / `IPPROTO_UDP`).
    pub(crate) l4proto: u8,
    /// IPv6 flow label word (`0` for IPv4).
    pub(crate) ip6_flow: u32,
    /// TCP header fields when packet is TCP.
    pub(crate) tcp: Option<TcpFeedMeta<'a>>,
    /// `true` when packet carries a UDP header.
    pub(crate) is_udp: bool,
    /// Payload length in bytes.
    pub(crate) payload_len: usize,
}

/// Updates TCP state transitions, sequence tracking, and directional counters (`ConntrackFeedPacket`).
pub(crate) fn feed_packet(
    entry: &mut CtrackEntry,
    lua: Option<&Lua>,
    b_reverse: bool,
    meta: PacketFeedMeta<'_>,
    now: MonotonicTime,
) -> mlua::Result<()>
{
    let len_u16 = (meta
        .payload_len
        .min(usize::from(u16::MAX))) as u16;

    if let Some(tcp) = meta.tcp
    {
        if is_tcp_syn(tcp.flags)
        {
            if b_reverse
            {
                // Reject unexpected reverse-direction SYN so it cannot reset an active flow.
                return Ok(());
            }
            if entry.pos.state != ConnState::Syn
            {
                entry.reinit(lua)?;
            }
            entry
                .pos
                .client
                .seq0 = tcp.seq;
        }
        else if is_tcp_synack(tcp.flags)
        {
            if !b_reverse
            {
                return Ok(());
            }
            let derived_client_seq0 = tcp
                .ack
                .wrapping_sub(1);
            if entry.pos.state != ConnState::Syn
                && entry
                    .pos
                    .client
                    .seq0
                    != derived_client_seq0
            {
                entry.reinit(lua)?;
            }
            if entry
                .pos
                .client
                .seq0
                == 0
            {
                entry
                    .pos
                    .client
                    .seq0 = derived_client_seq0;
            }
            entry
                .pos
                .server
                .seq0 = tcp.seq;
        }
        else if (tcp.flags & (TH_FIN | TH_RST)) != 0
        {
            if !b_reverse
            {
                entry.client_closed = true;
            }
            entry.pos.state = ConnState::Fin;
        }
        else if entry.pos.state == ConnState::Syn
        {
            entry.pos.state = ConnState::Established;
            if !b_reverse
                && entry
                    .pos
                    .server
                    .seq0
                    == 0
            {
                entry
                    .pos
                    .server
                    .seq0 = tcp
                    .ack
                    .wrapping_sub(1);
            }
        }
        apply_tcp_pos(entry, b_reverse, meta.ip6_flow, tcp, len_u16);
    }

    let direct = if b_reverse
    {
        &mut entry
            .pos
            .server
    }
    else
    {
        &mut entry
            .pos
            .client
    };
    direct.pcounter = direct
        .pcounter
        .saturating_add(1);
    if len_u16 > 0
    {
        direct.pdcounter = direct
            .pdcounter
            .saturating_add(1);
        direct.pbcounter = direct
            .pbcounter
            .saturating_add(u64::from(len_u16));
    }

    entry
        .pos
        .ipproto = meta.l4proto;
    entry
        .pos
        .t_last = now;
    if entry
        .t_start
        .sec
        == 0
        && entry
            .t_start
            .nsec
            == 0
    {
        entry.t_start = now;
    }
    Ok(())
}

/// Updates TCP sequence numbers, window scaling, MSS, IPv6 flow label, and 2 GiB wrap latch.
fn apply_tcp_pos(entry: &mut CtrackEntry, b_reverse: bool, ip6_flow: u32, tcp: TcpFeedMeta<'_>, len_u16: u16)
{
    let state = entry.pos.state;
    let (direct, reverse) = if b_reverse
    {
        (
            &mut entry
                .pos
                .server,
            &mut entry
                .pos
                .client,
        )
    }
    else
    {
        (
            &mut entry
                .pos
                .client,
            &mut entry
                .pos
                .server,
        )
    };

    if ip6_flow != 0
    {
        direct.ip6flow = ip6_flow;
    }

    direct.winsize = tcp.window;
    direct.winsize_calc = u32::from(tcp.window);
    if state == ConnState::Syn
    {
        let (scale, mss) = match tcp.syn_opts
        {
            SynOptions::Parsed(opts) => (extract_tcp_scale(opts), extract_tcp_mss(opts)),
            SynOptions::Raw(raw) => extract_raw_tcp_scale_mss(raw),
        };
        if let Some(s) = scale
        {
            direct.scale = s;
        }
        direct.mss = mss;
    }
    else
    {
        direct.winsize_calc = direct
            .winsize_calc
            .wrapping_shl(u32::from(direct.scale));
    }

    direct.seq_last = tcp.seq;
    direct.pos = direct
        .seq_last
        .wrapping_add(u32::from(len_u16));
    reverse.seq_last = tcp.ack;
    reverse.pos = tcp.ack;

    if state == ConnState::Syn
    {
        direct.uppos_prev = direct.pos;
        direct.uppos = direct.pos;
    }
    else if len_u16 > 0
    {
        direct.uppos_prev = direct.uppos;
        if (direct
            .pos
            .wrapping_sub(direct.uppos)
            & SEQ_MSB_MASK)
            == 0
        {
            direct.uppos = direct.pos;
        }
    }

    if !direct.rseq_over_2g
        && (direct
            .seq_last
            .wrapping_sub(direct.seq0)
            & SEQ_MSB_MASK)
            != 0
    {
        direct.rseq_over_2g = true;
    }
    if !reverse.rseq_over_2g
        && (reverse
            .seq_last
            .wrapping_sub(reverse.seq0)
            & SEQ_MSB_MASK)
            != 0
    {
        reverse.rseq_over_2g = true;
    }
}
