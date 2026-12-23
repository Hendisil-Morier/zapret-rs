//! Bounds-checked byte cursor, header validators, IPv4/TCP/UDP/ICMP parsers, and L3/L4 packet dissection.

/// Destination IP address representation returned by [`extract_dst`].
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Protocol numbers, header base lengths, TCP option kinds, and IPv4 fragmentation masks.
use crate::packet::constants::{
    ICMP_BASE_LEN, IP_BASE_LEN, IP6_BASE_LEN, IPPROTO_TCP, TCP_BASE_LEN, TCP_KIND_END, TCP_KIND_NOOP,
    UDP_BASE_LEN,
};
/// Parsed L3/L4 header structs, packet container, and typed dissection error variants.
use crate::packet::types::{
    DissectedPacket, Dissecter, IcmpHeader, Ipv4Header, PacketError, TcpHeader, TcpOption, UdpHeader,
};
/// Shared zero-copy dissector materialized to owned structs for packet reconstruction and Lua.
use crate::packet::view::{TcpHeaderView, dissect_packet_view};

/// Bounds-checked reader over a borrowed network packet byte slice.
pub struct ByteReader<'a>
{
    /// Underlying packet byte slice.
    data: &'a [u8],
    /// Current read cursor offset in bytes.
    pos: usize,
}

/// Convenience result alias for packet parsing operations.
pub type PEResult<T> = Result<T, PacketError>;

impl<'a> ByteReader<'a>
{
    /// Creates a new `ByteReader` positioned at byte 0 of `data`.
    pub fn new(data: &'a [u8]) -> Self
    {
        Self { data, pos: 0 }
    }

    /// Returns the current byte offset of the reader cursor.
    pub fn pos(&self) -> usize
    {
        self.pos
    }

    /// Borrows the next `len` bytes and advances `pos`, returning `Truncated` on overflow or EOF.
    pub fn read_bytes(&mut self, len: usize) -> PEResult<&'a [u8]>
    {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(PacketError::Truncated)?;

        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(PacketError::Truncated)?;

        self.pos = end;

        Ok(slice)
    }

    /// Reads an exact fixed-size array `[u8; N]` and advances `pos`.
    pub fn read_array<const N: usize>(&mut self) -> PEResult<[u8; N]>
    {
        self.read_bytes(N)?
            .try_into()
            .map_err(|_| PacketError::Truncated)
    }

    /// Reads the next single unsigned byte (`u8`).
    pub fn read_u8(&mut self) -> PEResult<u8>
    {
        let byte = self.read_bytes(1)?[0];

        Ok(byte)
    }

    /// Reads the next big-endian `u16`.
    pub fn read_u16(&mut self) -> PEResult<u16>
    {
        let b = self.read_array::<2>()?;

        Ok(u16::from_be_bytes(b))
    }

    /// Reads the next big-endian `u32`.
    pub fn read_u32(&mut self) -> PEResult<u32>
    {
        let b = self.read_array::<4>()?;

        Ok(u32::from_be_bytes(b))
    }

    /// Advances the cursor by `len` bytes without returning the skipped slice.
    pub fn skip(&mut self, len: usize) -> PEResult<()>
    {
        self.read_bytes(len)
            .map(|_| ())
    }

    /// Returns all unread bytes remaining past `pos`.
    pub fn remaining(&self) -> &'a [u8]
    {
        self.data
            .get(self.pos..)
            .unwrap_or(&[])
    }

    /// Shrinks the readable end of the buffer to `max_len`, dropping trailing link-layer padding.
    pub fn truncate(&mut self, max_len: usize) -> PEResult<()>
    {
        if max_len > self.data.len() || max_len < self.pos
        {
            return Err(PacketError::Truncated);
        }

        self.data = &self.data[..max_len];

        Ok(())
    }
}

/// Parses an IPv4 header from a [`ByteReader`] while strictly enforcing version 4 and IHL >= 20.
pub fn parse_ipv4_header(r: &mut ByteReader<'_>) -> PEResult<Ipv4Header>
{
    let ver_ihl = r.read_u8()?;

    let version = upper_4bits(ver_ihl);
    if version != 4
    {
        return Err(PacketError::UnsupportedVersion(version));
    }

    let header_len = lower_4bits(ver_ihl);
    let ip_bytes_len = (header_len as usize) * 4;

    if ip_bytes_len < IP_BASE_LEN
    {
        return Err(PacketError::InvalidHeaderLen(ip_bytes_len));
    }

    Ok(Ipv4Header {
        version,
        header_len,

        tos: r.read_u8()?,
        total_len: r.read_u16()?,

        id: r.read_u16()?,
        frag_off: r.read_u16()?,
        ttl: r.read_u8()?,

        protocol: r.read_u8()?,
        checksum: r.read_u16()?,

        src: r.read_array::<4>()?,
        dst: r.read_array::<4>()?,

        options: r
            .read_bytes(ip_bytes_len - IP_BASE_LEN)?
            .to_vec(),
    })
}

/// Parses a TCP header from a [`ByteReader`] and decodes its options past byte 20.
fn parse_tcp_header(reader: &mut ByteReader<'_>) -> PEResult<TcpHeader>
{
    let s_port = reader.read_u16()?;
    let d_port = reader.read_u16()?;

    let seq = reader.read_u32()?;
    let ack = reader.read_u32()?;

    let off_res = reader.read_u8()?;
    let data_offset = upper_4bits(off_res);
    let reserved = lower_4bits(off_res);

    let tcp_bytes_len = (data_offset as usize) * 4;
    if tcp_bytes_len < TCP_BASE_LEN
    {
        return Err(PacketError::InvalidHeaderLen(tcp_bytes_len));
    }

    let flags = reader.read_u8()?;
    let window = reader.read_u16()?;
    let checksum = reader.read_u16()?;
    let urgent_ptr = reader.read_u16()?;
    let option_bytes = reader.read_bytes(tcp_bytes_len - TCP_BASE_LEN)?;

    Ok(TcpHeader {
        s_port,
        d_port,
        seq,
        ack,
        data_offset,
        reserved,
        flags,
        window,
        checksum,
        urgent_ptr,
        options: parse_tcp_option(option_bytes),
    })
}

/// Parses an IPv4 + TCP packet buffer into [`Dissecter`], trimming trailing link-layer padding.
pub fn parse_ipv4_tcp(raw: &[u8]) -> PEResult<Dissecter>
{
    let mut reader = ByteReader::new(raw);

    let ip = parse_ipv4_header(&mut reader)?;
    reader.truncate(ip.total_len as usize)?;

    if ip.protocol != IPPROTO_TCP
    {
        return Err(PacketError::UnsupportedProtocol(ip.protocol));
    }

    let tcp = parse_tcp_header(&mut reader)?;
    let payload = reader
        .remaining()
        .to_vec();

    Ok(Dissecter { ip, tcp, payload })
}

/// Parses variable-length TCP options past byte 20, stripping only trailing END padding bytes.
pub(crate) fn parse_tcp_option(input: &[u8]) -> Vec<TcpOption>
{
    let mut reader = ByteReader::new(input);
    let mut option = Vec::new();

    while let Ok(kind) = reader.read_u8()
    {
        if kind == TCP_KIND_END || kind == TCP_KIND_NOOP
        {
            option.push(TcpOption { kind, data: None });
        }
        else
        {
            let Ok(len) = reader.read_u8()
            else
            {
                break;
            };
            let Some(data_len) = (len as usize).checked_sub(2)
            else
            {
                break;
            };

            let Ok(data) = reader.read_bytes(data_len)
            else
            {
                break;
            };

            option.push(TcpOption { kind, data: Some(data.to_vec()) });
        }
    }

    // Strip trailing END padding while preserving any END bytes embedded between other options.
    while option
        .last()
        .is_some_and(|opt| opt.kind == TCP_KIND_END)
    {
        option.pop();
    }

    option
}

/// Parses standalone IPv4 header bytes matching `zapret2`'s `lua_push_iphdr`.
pub fn dissect_ipv4_header(raw: &[u8]) -> Option<Ipv4Header>
{
    if raw.len() < IP_BASE_LEN
    {
        return None;
    }
    let version = upper_4bits(raw[0]);
    let header_len = lower_4bits(raw[0]);
    let ihl_bytes = (header_len as usize) * 4;
    let options = if ihl_bytes > IP_BASE_LEN && ihl_bytes <= raw.len()
    {
        raw[IP_BASE_LEN..ihl_bytes].to_vec()
    }
    else
    {
        Vec::new()
    };

    Some(Ipv4Header {
        version,
        header_len,
        tos: raw[1],
        total_len: u16::from_be_bytes([raw[2], raw[3]]),
        id: u16::from_be_bytes([raw[4], raw[5]]),
        frag_off: u16::from_be_bytes([raw[6], raw[7]]),
        ttl: raw[8],
        protocol: raw[9],
        checksum: u16::from_be_bytes([raw[10], raw[11]]),
        src: raw[12..16]
            .try_into()
            .ok()?,
        dst: raw[16..20]
            .try_into()
            .ok()?,
        options,
    })
}

/// Parses standalone TCP header bytes (clamping options to `raw.len()`) matching `lua_push_tcphdr`.
pub fn dissect_tcp_header(raw: &[u8]) -> Option<TcpHeader>
{
    if raw.len() < TCP_BASE_LEN
    {
        return None;
    }
    Some(
        TcpHeaderView::parse_raw(raw)
            .0
            .to_owned(),
    )
}

/// Parses standalone 8-byte UDP header bytes matching `lua_push_udphdr`.
pub fn dissect_udp_header(raw: &[u8]) -> Option<UdpHeader>
{
    if raw.len() < UDP_BASE_LEN
    {
        return None;
    }
    Some(UdpHeader {
        s_port: u16::from_be_bytes([raw[0], raw[1]]),
        d_port: u16::from_be_bytes([raw[2], raw[3]]),
        len: u16::from_be_bytes([raw[4], raw[5]]),
        checksum: u16::from_be_bytes([raw[6], raw[7]]),
    })
}

/// Parses standalone 8-byte ICMPv4/ICMPv6 header bytes matching `lua_push_icmphdr`.
pub fn dissect_icmp_header(raw: &[u8]) -> Option<IcmpHeader>
{
    if raw.len() < ICMP_BASE_LEN
    {
        return None;
    }
    Some(IcmpHeader {
        icmp_type: raw[0],
        icmp_code: raw[1],
        checksum: u16::from_be_bytes([raw[2], raw[3]]),
        data: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
    })
}

/// Dissects a complete L3/L4 packet into [`DissectedPacket`], matching `zapret2`'s `proto_dissect_l3l4`.
pub fn dissect_packet(raw: &[u8], no_payload_check: bool) -> DissectedPacket
{
    dissect_packet_view(raw, no_payload_check).to_owned()
}

/// Extracts the high 4 bits of a packed header byte (e.g., IP version or TCP data offset).
pub(crate) fn upper_4bits(input: u8) -> u8
{
    input >> 4
}

/// Extracts the low 4 bits of a packed header byte (e.g., IPv4 IHL or TCP reserved bits).
pub(crate) fn lower_4bits(input: u8) -> u8
{
    input & 0x0F
}

/// Validates that `raw` starts with a well-formed IPv4 header whose declared lengths fit inside `raw`.
pub fn check_ipv4_header(raw: &[u8]) -> bool
{
    if raw.len() < IP_BASE_LEN
    {
        return false;
    }
    if upper_4bits(raw[0]) != 4
    {
        return false;
    }
    let ip_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    let ihl_bytes = (lower_4bits(raw[0]) as usize) * 4;
    ihl_bytes >= IP_BASE_LEN && ip_len >= ihl_bytes && raw.len() >= ihl_bytes
}

/// Validates that `raw` holds at least the full `ip_len` declared in its IPv4 header.
pub fn check_ipv4_payload(raw: &[u8]) -> bool
{
    if raw.len() < IP_BASE_LEN
    {
        return false;
    }
    let ip_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    raw.len() >= ip_len
}

/// Validates that `raw` starts with a 40-byte IPv6 base header (`version == 6`).
pub fn check_ipv6_header(raw: &[u8]) -> bool
{
    raw.len() >= IP6_BASE_LEN && (raw[0] & 0xF0) == 0x60
}

/// Validates that `raw` holds at least `40 + ip6_plen` bytes.
pub fn check_ipv6_payload(raw: &[u8]) -> bool
{
    if raw.len() < IP6_BASE_LEN
    {
        return false;
    }
    let plen = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    raw.len() >= IP6_BASE_LEN + plen
}

/// Validates that `raw` holds a complete TCP header including its variable-length options.
pub fn check_tcp_header(raw: &[u8]) -> bool
{
    if raw.len() < TCP_BASE_LEN
    {
        return false;
    }
    let off = (upper_4bits(raw[12]) as usize) * 4;
    off >= TCP_BASE_LEN && raw.len() >= off
}

/// Validates that `raw` holds at least an 8-byte UDP header.
pub fn check_udp_header(raw: &[u8]) -> bool
{
    raw.len() >= UDP_BASE_LEN
}

/// Validates that `raw` holds at least the full length declared in `uh_ulen`.
pub fn check_udp_payload(raw: &[u8]) -> bool
{
    if raw.len() < UDP_BASE_LEN
    {
        return false;
    }
    let ulen = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    ulen >= UDP_BASE_LEN && raw.len() >= ulen
}

/// Validates that `raw` holds at least an 8-byte ICMPv4/ICMPv6 base header.
pub fn check_icmp_header(raw: &[u8]) -> bool
{
    raw.len() >= ICMP_BASE_LEN
}

/// Extracts the destination [`IpAddr`] from a raw IPv4 or IPv6 packet, matching `extract_dst`.
pub fn extract_dst(raw: &[u8]) -> PEResult<IpAddr>
{
    if check_ipv4_header(raw)
    {
        let dst: [u8; 4] = raw[16..20]
            .try_into()
            .map_err(|_| PacketError::Truncated)?;
        Ok(IpAddr::V4(Ipv4Addr::from(dst)))
    }
    else if check_ipv6_header(raw)
    {
        let dst: [u8; 16] = raw[24..40]
            .try_into()
            .map_err(|_| PacketError::Truncated)?;
        Ok(IpAddr::V6(Ipv6Addr::from(dst)))
    }
    else if !raw.is_empty()
    {
        let ver = upper_4bits(raw[0]);
        if ver != 4 && ver != 6
        {
            Err(PacketError::UnsupportedVersion(ver))
        }
        else
        {
            Err(PacketError::Truncated)
        }
    }
    else
    {
        Err(PacketError::Truncated)
    }
}
