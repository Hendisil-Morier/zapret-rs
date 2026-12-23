//! Zero-copy borrowed packet views (`DissectedPacketView`) for allocation-free packet inspection.

/// Wire header constants and protocol numbers (`IP_*`, `TCP_*`, `UDP_*`, `ICMP_*`).
use crate::packet::constants::{
    ICMP_BASE_LEN, IP_BASE_LEN, IP_MF, IP_OFFMASK, IP6_BASE_LEN, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP,
    IPPROTO_UDP, TCP_BASE_LEN, TCP_KIND_END, TCP_KIND_MSS, TCP_KIND_NOOP, TCP_KIND_SCALE, UDP_BASE_LEN,
};
/// Wire header bounds validators and nibble extractors matching `zapret2`.
use crate::packet::dissecter::{
    check_icmp_header, check_ipv4_header, check_ipv4_payload, check_ipv6_header, check_ipv6_payload,
    check_tcp_header, check_udp_header, check_udp_payload, lower_4bits, upper_4bits,
};
/// Option decoder and standalone ICMP header decoder reused only when materializing owned packets.
use crate::packet::dissecter::{dissect_icmp_header, dissect_udp_header, parse_tcp_option};
/// Zero-allocation IPv6 extension-header chain scanner and materializer.
use crate::packet::ipv6_ext::{dissect_ipv6_base, scan_ipv6_exthdrs_bounds, walk_ipv6_exthdrs};
/// Owned dissected packet structs constructed lazily when Lua execution runs.
use crate::packet::types::{DissectedPacket, IcmpHeader, Ipv4Header, TcpHeader, UdpHeader};

/// RFC 7323 maximum legal TCP window scale shift value (`14`).
const TCP_MAX_WINDOW_SCALE: u8 = 14;

/// Borrowed IPv4 header fields pointing at trailing option bytes without allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4HeaderView<'a>
{
    /// IP version nibble (`4`).
    pub version: u8,
    /// Header length in 32-bit words (`ip_hl`).
    pub header_len: u8,
    /// Type of Service / DSCP + ECN bits (`ip_tos`).
    pub tos: u8,
    /// Total IPv4 datagram length in bytes (`ip_len`).
    pub total_len: u16,
    /// Packet identification field (`ip_id`).
    pub id: u16,
    /// Fragmentation flags and 13-bit offset (`ip_off`).
    pub frag_off: u16,
    /// Time to Live hop limit (`ip_ttl`).
    pub ttl: u8,
    /// Inner transport protocol identifier (`ip_p`).
    pub protocol: u8,
    /// IPv4 header checksum (`ip_sum`).
    pub checksum: u16,
    /// Source IPv4 address octets.
    pub src: [u8; 4],
    /// Destination IPv4 address octets.
    pub dst: [u8; 4],
    /// Borrowed raw IPv4 options beyond byte 20.
    pub options: &'a [u8],
}

/// Borrowed IPv6 base header fields backed by the underlying L3 slice for lazy ext-header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6HeaderView<'a>
{
    /// Version, traffic class, and flow label (`ip6_flow`).
    pub flow: u32,
    /// IPv6 payload length following base 40-byte header (`ip6_plen`).
    pub payload_len: u16,
    /// Initial `Next Header` identifier (`ip6_nxt`).
    pub next_header: u8,
    /// Hop Limit (`ip6_hlim`).
    pub hop_limit: u8,
    /// Source IPv6 address bytes.
    pub src: [u8; 16],
    /// Destination IPv6 address bytes.
    pub dst: [u8; 16],
    /// Raw IPv6 packet slice covering base header + extension headers for lazy materialization.
    pub l3_raw: &'a [u8],
}

/// Borrowed TCP header fields keeping raw TCP option bytes unparsed until `SYN` or Lua serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeaderView<'a>
{
    /// Sender TCP port (`th_sport`).
    pub s_port: u16,
    /// Destination TCP port (`th_dport`).
    pub d_port: u16,
    /// TCP sequence number (`th_seq`).
    pub seq: u32,
    /// TCP acknowledgment number (`th_ack`).
    pub ack: u32,
    /// Lower 4 reserved bits of the offset byte (`th_x2`).
    pub reserved: u8,
    /// TCP header size in 32-bit words (`th_off`).
    pub data_offset: u8,
    /// TCP flag bits (`th_flags`).
    pub flags: u8,
    /// Advertised receive window size (`th_win`).
    pub window: u16,
    /// TCP checksum (`th_sum`).
    pub checksum: u16,
    /// Urgent pointer (`th_urp`).
    pub urgent_ptr: u16,
    /// Borrowed raw TCP options beyond byte 20.
    pub options_raw: &'a [u8],
}

/// Zero-copy borrowed packet dissection view used across the engine dispatch and conntrack hot path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DissectedPacketView<'a>
{
    /// Byte fragment offset within reassembled IP datagram when fragmented.
    pub frag_off: Option<u16>,
    /// Borrowed IPv4 header when L3 is IPv4.
    pub ip: Option<Ipv4HeaderView<'a>>,
    /// Borrowed IPv6 header when L3 is IPv6.
    pub ip6: Option<Ipv6HeaderView<'a>>,
    /// Borrowed TCP header when unfragmented L4 is TCP.
    pub tcp: Option<TcpHeaderView<'a>>,
    /// Parsed UDP header when unfragmented L4 is UDP.
    pub udp: Option<UdpHeader>,
    /// Parsed ICMP header when unfragmented L4 is ICMPv4 or ICMPv6.
    pub icmp: Option<IcmpHeader>,
    /// L3 header length in bytes (`20..=60` IPv4 or `40+` IPv6).
    pub l3_len: usize,
    /// L4 header length in bytes.
    pub l4_len: usize,
    /// Resolved transport protocol number.
    pub l4proto: u8,
    /// Total L4 bytes (`header + payload`).
    pub transport_len: usize,
    /// Zero-copy slice referencing the transport/inner payload bytes.
    pub payload: &'a [u8],
}

impl Ipv4HeaderView<'_>
{
    /// Converts this borrowed IPv4 view into an owned [`Ipv4Header`].
    pub fn to_owned(self) -> Ipv4Header
    {
        let Self {
            version,
            header_len,
            tos,
            total_len,
            id,
            frag_off,
            ttl,
            protocol,
            checksum,
            src,
            dst,
            options,
        } = self;
        Ipv4Header {
            version,
            header_len,
            tos,
            total_len,
            id,
            frag_off,
            ttl,
            protocol,
            checksum,
            src,
            dst,
            options: options.to_vec(),
        }
    }
}

impl<'a> TcpHeaderView<'a>
{
    /// Parses a borrowed TCP header and clamped byte length from `raw` (`raw.len() >= TCP_BASE_LEN`).
    #[inline]
    pub(crate) fn parse_raw(raw: &'a [u8]) -> (Self, usize)
    {
        let data_offset = upper_4bits(raw[12]);
        let l4_len = ((data_offset as usize) * 4).min(raw.len());
        let options_raw = if l4_len > TCP_BASE_LEN { &raw[TCP_BASE_LEN..l4_len] } else { &[] };
        let view = Self {
            s_port: u16::from_be_bytes([raw[0], raw[1]]),
            d_port: u16::from_be_bytes([raw[2], raw[3]]),
            seq: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ack: u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
            reserved: lower_4bits(raw[12]),
            data_offset,
            flags: raw[13],
            window: u16::from_be_bytes([raw[14], raw[15]]),
            checksum: u16::from_be_bytes([raw[16], raw[17]]),
            urgent_ptr: u16::from_be_bytes([raw[18], raw[19]]),
            options_raw,
        };
        (view, l4_len)
    }

    /// Converts this borrowed TCP view into an owned [`TcpHeader`], lazily parsing options.
    pub fn to_owned(self) -> TcpHeader
    {
        let Self {
            s_port,
            d_port,
            seq,
            ack,
            reserved,
            data_offset,
            flags,
            window,
            checksum,
            urgent_ptr,
            options_raw,
        } = self;
        TcpHeader {
            s_port,
            d_port,
            seq,
            ack,
            reserved,
            data_offset,
            flags,
            window,
            checksum,
            urgent_ptr,
            options: if options_raw.is_empty() { Vec::new() } else { parse_tcp_option(options_raw) },
        }
    }
}

impl DissectedPacketView<'_>
{
    /// Materializes a heap-owned [`DissectedPacket`] (called only when full mutation is required).
    pub fn to_owned(&self) -> DissectedPacket
    {
        let ip = self
            .ip
            .map(Ipv4HeaderView::to_owned);
        let ip6 = self
            .ip6
            .map(|v| {
                let walk = walk_ipv6_exthdrs(v.l3_raw);
                dissect_ipv6_base(v.l3_raw, walk.exthdrs)
            });
        let tcp = self
            .tcp
            .map(TcpHeaderView::to_owned);
        let has_l3 = ip.is_some() || ip6.is_some();
        DissectedPacket {
            frag_off: self.frag_off,
            ip,
            ip6,
            tcp,
            udp: self.udp,
            icmp: self.icmp,
            l3_len: self.l3_len,
            l4_len: self.l4_len,
            l4proto: self.l4proto,
            transport_len: self.transport_len,
            payload: has_l3.then(|| {
                self.payload
                    .to_vec()
            }),
        }
    }
}

/// Scans raw wire TCP option bytes directly for `(window_scale, mss)` without heap allocation.
pub fn extract_raw_tcp_scale_mss(options_raw: &[u8]) -> (Option<u8>, u16)
{
    let mut scale = None;
    let mut mss = 0u16;
    let mut i = 0usize;
    while i < options_raw.len()
    {
        let kind = options_raw[i];
        if kind == TCP_KIND_END
        {
            break;
        }
        if kind == TCP_KIND_NOOP
        {
            i += 1;
            continue;
        }
        let Some(&len) = options_raw.get(i + 1)
        else
        {
            break;
        };
        let len = len as usize;
        if len < 2 || i + len > options_raw.len()
        {
            break;
        }
        if kind == TCP_KIND_SCALE && len == 3 && scale.is_none()
        {
            scale = Some(options_raw[i + 2].min(TCP_MAX_WINDOW_SCALE));
        }
        else if kind == TCP_KIND_MSS && len == 4 && mss == 0
        {
            mss = u16::from_be_bytes([options_raw[i + 2], options_raw[i + 3]]);
        }
        i += len;
    }
    (scale, mss)
}

/// Dissects `raw` into a zero-copy [`DissectedPacketView`] without allocating payload or option vectors.
pub fn dissect_packet_view(raw: &[u8], no_payload_check: bool) -> DissectedPacketView<'_>
{
    let mut view = DissectedPacketView::default();
    let pkt: &[u8];
    let is_frag: bool;

    if check_ipv4_header(raw) && (no_payload_check || check_ipv4_payload(raw))
    {
        let version = upper_4bits(raw[0]);
        let header_len = lower_4bits(raw[0]);
        let total_len = u16::from_be_bytes([raw[2], raw[3]]);
        let iplen = (total_len as usize).min(raw.len());
        pkt = &raw[..iplen];
        let ihl_bytes = (header_len as usize) * 4;
        let frag_raw = u16::from_be_bytes([raw[6], raw[7]]);
        is_frag = (frag_raw & (IP_OFFMASK | IP_MF)) != 0;
        if is_frag
        {
            view.frag_off = Some((frag_raw & IP_OFFMASK) << 3);
        }
        let options = if ihl_bytes > IP_BASE_LEN && ihl_bytes <= pkt.len()
        {
            &pkt[IP_BASE_LEN..ihl_bytes]
        }
        else
        {
            &[]
        };
        let protocol = raw[9];
        view.l4proto = protocol;
        view.l3_len = ihl_bytes;
        view.ip = Some(Ipv4HeaderView {
            version,
            header_len,
            tos: raw[1],
            total_len,
            id: u16::from_be_bytes([raw[4], raw[5]]),
            frag_off: frag_raw,
            ttl: raw[8],
            protocol,
            checksum: u16::from_be_bytes([raw[10], raw[11]]),
            src: [raw[12], raw[13], raw[14], raw[15]],
            dst: [raw[16], raw[17], raw[18], raw[19]],
            options,
        });
    }
    else if check_ipv6_header(raw) && (no_payload_check || check_ipv6_payload(raw))
    {
        let payload_len = u16::from_be_bytes([raw[4], raw[5]]);
        let iplen = (IP6_BASE_LEN + usize::from(payload_len)).min(raw.len());
        pkt = &raw[..iplen];
        let walk = scan_ipv6_exthdrs_bounds(pkt);
        if !walk.chain_valid
        {
            return view;
        }
        is_frag = walk.frag;
        if is_frag
        {
            view.frag_off = Some(walk.frag_off);
        }
        view.l4proto = walk.l4_proto;
        view.l3_len = walk.l3_len;
        view.ip6 = Some(Ipv6HeaderView {
            flow: u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]),
            payload_len,
            next_header: pkt[6],
            hop_limit: pkt[7],
            src: pkt[8..24]
                .try_into()
                .unwrap_or([0u8; 16]),
            dst: pkt[24..40]
                .try_into()
                .unwrap_or([0u8; 16]),
            l3_raw: pkt,
        });
    }
    else
    {
        return view;
    }

    let mut rem = &pkt[view.l3_len..];
    view.transport_len = rem.len();
    if !is_frag
    {
        if view.l4proto == IPPROTO_TCP && check_tcp_header(rem) && rem.len() >= TCP_BASE_LEN
        {
            let (tcp_view, l4_len) = TcpHeaderView::parse_raw(rem);
            view.l4_len = l4_len;
            view.tcp = Some(tcp_view);
            rem = &rem[l4_len..];
        }
        else if view.l4proto == IPPROTO_UDP
            && check_udp_header(rem)
            && (no_payload_check || check_udp_payload(rem))
            && let Some(udp) = dissect_udp_header(rem)
        {
            view.l4_len = UDP_BASE_LEN;
            view.udp = Some(udp);
            rem = &rem[UDP_BASE_LEN..];
        }
        else if (view.l4proto == IPPROTO_ICMP || view.l4proto == IPPROTO_ICMPV6)
            && check_icmp_header(rem)
            && let Some(icmp) = dissect_icmp_header(rem)
        {
            view.l4_len = ICMP_BASE_LEN;
            view.icmp = Some(icmp);
            rem = &rem[ICMP_BASE_LEN..];
        }
    }
    view.payload = rem;
    view
}
