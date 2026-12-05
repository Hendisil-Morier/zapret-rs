//! Rust packet header / dissect struct to Lua table serializers (`*_to_lua`).

/// Standard IP address enum converted into wire-format Lua strings.
use std::net::IpAddr;

/// Core `mlua` Lua state, string handles, and table builder handles.
use mlua::{Lua, LuaString, Table};

/// IPv6 base header length constant avoiding empty extension-header walks on plain IPv6 packets.
use crate::packet::constants::IP6_BASE_LEN;
/// Option parser invoked lazily only when TCP options bytes are non-empty.
use crate::packet::dissecter::parse_tcp_option;
/// IPv6 extension-header chain walker invoked lazily only when extension headers exist.
use crate::packet::ipv6_ext::walk_ipv6_exthdrs;
/// Parsed L3/L4 header and packet structs.
use crate::packet::types::{
    DissectedPacket, IcmpHeader, Ipv4Header, Ipv6ExtHeader, Ipv6Header, TcpHeader, TcpOption, UdpHeader,
};
/// Zero-copy borrowed packet and header views encoded directly into Lua without intermediate Vecs.
use crate::packet::view::{DissectedPacketView, Ipv6HeaderView, TcpHeaderView};

/// Common header fields shared between [`Ipv4Header`] and [`Ipv4HeaderView`].
struct Ipv4LuaFields<'a>
{
    /// IP version nibble (`4`).
    version: u8,
    /// Header length in 32-bit words (`ip_hl`).
    header_len: u8,
    /// Type of Service (`ip_tos`).
    tos: u8,
    /// Total datagram length (`ip_len`).
    total_len: u16,
    /// Packet identification (`ip_id`).
    id: u16,
    /// Fragmentation flags and offset (`ip_off`).
    frag_off: u16,
    /// Hop limit (`ip_ttl`).
    ttl: u8,
    /// Transport protocol number (`ip_p`).
    protocol: u8,
    /// Header checksum (`ip_sum`).
    checksum: u16,
    /// Source address octets.
    src: [u8; 4],
    /// Destination address octets.
    dst: [u8; 4],
    /// Raw trailing IPv4 option bytes.
    options: &'a [u8],
}

/// Serializes normalized IPv4 fields into a `zapret2`-compatible Lua `ip` table.
fn ipv4_fields_to_lua(lua: &Lua, ip: Ipv4LuaFields<'_>) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 12)?;
    tbl.raw_set("ip_v", ip.version)?;
    tbl.raw_set("ip_hl", ip.header_len)?;
    tbl.raw_set("ip_tos", ip.tos)?;
    tbl.raw_set("ip_len", ip.total_len)?;
    tbl.raw_set("ip_id", ip.id)?;
    tbl.raw_set("ip_off", ip.frag_off)?;
    tbl.raw_set("ip_ttl", ip.ttl)?;
    tbl.raw_set("ip_p", ip.protocol)?;
    tbl.raw_set("ip_sum", ip.checksum)?;
    tbl.raw_set("ip_src", lua.create_string(ip.src)?)?;
    tbl.raw_set("ip_dst", lua.create_string(ip.dst)?)?;
    if !ip
        .options
        .is_empty()
    {
        tbl.raw_set("options", lua.create_string(ip.options)?)?;
    }
    Ok(tbl)
}

/// Serializes an [`Ipv4Header`] into a `zapret2`-compatible Lua `ip` table.
pub fn ipv4_to_lua(lua: &Lua, ip: &Ipv4Header) -> mlua::Result<Table>
{
    ipv4_fields_to_lua(
        lua,
        Ipv4LuaFields {
            version: ip.version,
            header_len: ip.header_len,
            tos: ip.tos,
            total_len: ip.total_len,
            id: ip.id,
            frag_off: ip.frag_off,
            ttl: ip.ttl,
            protocol: ip.protocol,
            checksum: ip.checksum,
            src: ip.src,
            dst: ip.dst,
            options: &ip.options,
        },
    )
}

/// Common IPv6 header fields shared between [`Ipv6Header`] and [`Ipv6HeaderView`].
struct Ipv6LuaFields<'a>
{
    /// Version, traffic class, and flow label (`ip6_flow`).
    flow: u32,
    /// Optional IPv6 payload length (`ip6_plen`).
    payload_len: Option<u16>,
    /// Next Header protocol byte (`ip6_nxt`).
    next_header: u8,
    /// Hop Limit (`ip6_hlim`).
    hop_limit: u8,
    /// Source IPv6 address bytes.
    src: [u8; 16],
    /// Destination IPv6 address bytes.
    dst: [u8; 16],
    /// Decoded IPv6 extension header chain.
    exthdr: &'a [Ipv6ExtHeader],
}

/// Serializes normalized IPv6 fields and extension headers into a Lua `ip6` table.
fn ipv6_parts_to_lua(lua: &Lua, ip6: Ipv6LuaFields<'_>) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 7)?;
    tbl.raw_set("ip6_flow", i64::from(ip6.flow))?;
    tbl.raw_set(
        "ip6_plen",
        i64::from(
            ip6.payload_len
                .unwrap_or(0),
        ),
    )?;
    tbl.raw_set("ip6_nxt", ip6.next_header)?;
    tbl.raw_set("ip6_hlim", ip6.hop_limit)?;
    tbl.raw_set("ip6_src", lua.create_string(ip6.src)?)?;
    tbl.raw_set("ip6_dst", lua.create_string(ip6.dst)?)?;

    let ext_arr = lua.create_table_with_capacity(
        ip6.exthdr
            .len(),
        0,
    )?;
    for (idx, ext) in ip6
        .exthdr
        .iter()
        .enumerate()
    {
        let item = lua.create_table_with_capacity(0, 3)?;
        item.raw_set("type", ext.header_type)?;
        item.raw_set("next", ext.next_header)?;
        item.raw_set("data", lua.create_string(&ext.data)?)?;
        ext_arr.raw_set(idx + 1, item)?;
    }
    tbl.raw_set("exthdr", ext_arr)?;

    Ok(tbl)
}

/// Serializes an [`Ipv6Header`] and its `exthdr` list into a Lua `ip6` table.
pub fn ipv6_to_lua(lua: &Lua, ip6: &Ipv6Header) -> mlua::Result<Table>
{
    ipv6_parts_to_lua(
        lua,
        Ipv6LuaFields {
            flow: ip6.flow,
            payload_len: ip6.payload_len,
            next_header: ip6.next_header,
            hop_limit: ip6.hop_limit,
            src: ip6.src,
            dst: ip6.dst,
            exthdr: &ip6.exthdr,
        },
    )
}

/// Serializes a borrowed [`Ipv6HeaderView`] into Lua without walking when no extension headers exist.
fn ipv6_view_to_lua(lua: &Lua, ip6: &Ipv6HeaderView<'_>) -> mlua::Result<Table>
{
    if ip6
        .l3_raw
        .len()
        <= IP6_BASE_LEN
    {
        return ipv6_parts_to_lua(
            lua,
            Ipv6LuaFields {
                flow: ip6.flow,
                payload_len: Some(ip6.payload_len),
                next_header: ip6.next_header,
                hop_limit: ip6.hop_limit,
                src: ip6.src,
                dst: ip6.dst,
                exthdr: &[],
            },
        );
    }
    let walk = walk_ipv6_exthdrs(ip6.l3_raw);
    ipv6_parts_to_lua(
        lua,
        Ipv6LuaFields {
            flow: ip6.flow,
            payload_len: Some(ip6.payload_len),
            next_header: ip6.next_header,
            hop_limit: ip6.hop_limit,
            src: ip6.src,
            dst: ip6.dst,
            exthdr: &walk.exthdrs,
        },
    )
}

/// Common TCP header fields shared between [`TcpHeader`] and [`TcpHeaderView`].
struct TcpLuaFields<'a>
{
    /// Sender TCP port (`th_sport`).
    s_port: u16,
    /// Destination TCP port (`th_dport`).
    d_port: u16,
    /// TCP sequence number (`th_seq`).
    seq: u32,
    /// TCP acknowledgment number (`th_ack`).
    ack: u32,
    /// Lower 4 reserved bits (`th_x2`).
    reserved: u8,
    /// Data offset in 32-bit words (`th_off`).
    data_offset: u8,
    /// TCP flag bits (`th_flags`).
    flags: u8,
    /// Advertised receive window (`th_win`).
    window: u16,
    /// TCP checksum (`th_sum`).
    checksum: u16,
    /// Urgent pointer (`th_urp`).
    urgent_ptr: u16,
    /// Decoded TCP options slice encoded as `tcp.options`.
    options: &'a [TcpOption],
}

/// Serializes normalized TCP fields and options into a Lua `tcp` table.
fn tcp_fields_to_lua(lua: &Lua, tcp: TcpLuaFields<'_>) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 11)?;
    tbl.raw_set("th_sport", tcp.s_port)?;
    tbl.raw_set("th_dport", tcp.d_port)?;
    tbl.raw_set("th_seq", i64::from(tcp.seq))?;
    tbl.raw_set("th_ack", i64::from(tcp.ack))?;
    tbl.raw_set("th_x2", tcp.reserved)?;
    tbl.raw_set("th_off", tcp.data_offset)?;
    tbl.raw_set("th_flags", tcp.flags)?;
    tbl.raw_set("th_win", tcp.window)?;
    tbl.raw_set("th_sum", tcp.checksum)?;
    tbl.raw_set("th_urp", tcp.urgent_ptr)?;

    let opts = lua.create_table_with_capacity(
        tcp.options
            .len(),
        0,
    )?;
    for (idx, opt) in tcp
        .options
        .iter()
        .enumerate()
    {
        let entry = lua.create_table_with_capacity(0, 2)?;
        entry.raw_set("kind", opt.kind)?;
        if let Some(data) = &opt.data
        {
            entry.raw_set("data", lua.create_string(data)?)?;
        }
        opts.raw_set(idx + 1, entry)?;
    }
    tbl.raw_set("options", opts)?;

    Ok(tbl)
}

/// Serializes a [`TcpHeader`] into a Lua `tcp` table.
pub fn tcp_to_lua(lua: &Lua, tcp: &TcpHeader) -> mlua::Result<Table>
{
    tcp_fields_to_lua(
        lua,
        TcpLuaFields {
            s_port: tcp.s_port,
            d_port: tcp.d_port,
            seq: tcp.seq,
            ack: tcp.ack,
            reserved: tcp.reserved,
            data_offset: tcp.data_offset,
            flags: tcp.flags,
            window: tcp.window,
            checksum: tcp.checksum,
            urgent_ptr: tcp.urgent_ptr,
            options: &tcp.options,
        },
    )
}

/// Serializes a borrowed [`TcpHeaderView`] into Lua, skipping option parsing when empty.
fn tcp_view_to_lua(lua: &Lua, tcp: &TcpHeaderView<'_>) -> mlua::Result<Table>
{
    let parsed_opts = if tcp
        .options_raw
        .is_empty()
    {
        Vec::new()
    }
    else
    {
        parse_tcp_option(tcp.options_raw)
    };
    tcp_fields_to_lua(
        lua,
        TcpLuaFields {
            s_port: tcp.s_port,
            d_port: tcp.d_port,
            seq: tcp.seq,
            ack: tcp.ack,
            reserved: tcp.reserved,
            data_offset: tcp.data_offset,
            flags: tcp.flags,
            window: tcp.window,
            checksum: tcp.checksum,
            urgent_ptr: tcp.urgent_ptr,
            options: &parsed_opts,
        },
    )
}

/// Serializes a [`UdpHeader`] into a Lua `udp` table.
pub fn udp_to_lua(lua: &Lua, udp: &UdpHeader) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 4)?;
    tbl.raw_set("uh_sport", udp.s_port)?;
    tbl.raw_set("uh_dport", udp.d_port)?;
    tbl.raw_set("uh_ulen", udp.len)?;
    tbl.raw_set("uh_sum", udp.checksum)?;
    Ok(tbl)
}

/// Serializes an [`IcmpHeader`] into a Lua `icmp` table.
pub fn icmp_to_lua(lua: &Lua, icmp: &IcmpHeader) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 4)?;
    tbl.raw_set("icmp_type", icmp.icmp_type)?;
    tbl.raw_set("icmp_code", icmp.icmp_code)?;
    tbl.raw_set("icmp_cksum", icmp.checksum)?;
    tbl.raw_set("icmp_data", i64::from(icmp.data))?;
    Ok(tbl)
}

/// Creates a base `dis` table populated with common metadata and optional shared `payload` string.
fn create_dis_base(
    lua: &Lua,
    l4proto: u8,
    transport_len: usize,
    l3_len: usize,
    l4_len: usize,
    frag_off: Option<u16>,
    payload: Option<&[u8]>,
) -> mlua::Result<(Table, Option<LuaString>)>
{
    let tbl = lua.create_table_with_capacity(0, 11)?;
    tbl.raw_set("l4proto", l4proto)?;
    tbl.raw_set("transport_len", transport_len)?;
    tbl.raw_set("l3_len", l3_len)?;
    tbl.raw_set("l4_len", l4_len)?;

    let payload_lua = if let Some(bytes) = payload
    {
        let lua_str = lua.create_string(bytes)?;
        tbl.raw_set("payload", &lua_str)?;
        Some(lua_str)
    }
    else
    {
        None
    };
    if let Some(off) = frag_off
    {
        tbl.raw_set("frag_off", off)?;
    }
    Ok((tbl, payload_lua))
}

/// Serializes a complete [`DissectedPacket`] into a `zapret2`-compatible Lua `dis` table.
pub fn dissect_to_lua(lua: &Lua, dis: &DissectedPacket) -> mlua::Result<Table>
{
    let (tbl, _) = dissect_to_lua_with_payload(lua, dis)?;
    Ok(tbl)
}

/// Serializes a [`DissectedPacket`] and returns the interned Lua `payload` string if present.
pub fn dissect_to_lua_with_payload(
    lua: &Lua,
    dis: &DissectedPacket,
) -> mlua::Result<(Table, Option<LuaString>)>
{
    let (tbl, payload_lua) = create_dis_base(
        lua,
        dis.l4proto,
        dis.transport_len,
        dis.l3_len,
        dis.l4_len,
        dis.frag_off,
        dis.payload
            .as_deref(),
    )?;
    if let Some(ip) = &dis.ip
    {
        tbl.raw_set("ip", ipv4_to_lua(lua, ip)?)?;
    }
    if let Some(ip6) = &dis.ip6
    {
        tbl.raw_set("ip6", ipv6_to_lua(lua, ip6)?)?;
    }
    if let Some(tcp) = &dis.tcp
    {
        tbl.raw_set("tcp", tcp_to_lua(lua, tcp)?)?;
    }
    if let Some(udp) = &dis.udp
    {
        tbl.raw_set("udp", udp_to_lua(lua, udp)?)?;
    }
    if let Some(icmp) = &dis.icmp
    {
        tbl.raw_set("icmp", icmp_to_lua(lua, icmp)?)?;
    }
    Ok((tbl, payload_lua))
}

/// Serializes a borrowed [`DissectedPacketView`] directly into Lua without materializing heap copies.
pub fn dissect_view_to_lua_with_payload(
    lua: &Lua,
    dis: &DissectedPacketView<'_>,
) -> mlua::Result<(Table, Option<LuaString>)>
{
    let payload = (dis
        .ip
        .is_some()
        || dis
            .ip6
            .is_some())
    .then_some(dis.payload);
    let (tbl, payload_lua) =
        create_dis_base(lua, dis.l4proto, dis.transport_len, dis.l3_len, dis.l4_len, dis.frag_off, payload)?;
    if let Some(ip) = &dis.ip
    {
        tbl.raw_set(
            "ip",
            ipv4_fields_to_lua(
                lua,
                Ipv4LuaFields {
                    version: ip.version,
                    header_len: ip.header_len,
                    tos: ip.tos,
                    total_len: ip.total_len,
                    id: ip.id,
                    frag_off: ip.frag_off,
                    ttl: ip.ttl,
                    protocol: ip.protocol,
                    checksum: ip.checksum,
                    src: ip.src,
                    dst: ip.dst,
                    options: ip.options,
                },
            )?,
        )?;
    }
    if let Some(ip6) = &dis.ip6
    {
        tbl.raw_set("ip6", ipv6_view_to_lua(lua, ip6)?)?;
    }
    if let Some(tcp) = &dis.tcp
    {
        tbl.raw_set("tcp", tcp_view_to_lua(lua, tcp)?)?;
    }
    if let Some(udp) = &dis.udp
    {
        tbl.raw_set("udp", udp_to_lua(lua, udp)?)?;
    }
    if let Some(icmp) = &dis.icmp
    {
        tbl.raw_set("icmp", icmp_to_lua(lua, icmp)?)?;
    }
    Ok((tbl, payload_lua))
}

/// Converts a Rust [`IpAddr`] into its 4-byte or 16-byte wire representation for Lua bindings.
pub fn ip_to_wire_bytes(ip: IpAddr) -> Vec<u8>
{
    match ip
    {
        IpAddr::V4(v4) => v4
            .octets()
            .to_vec(),
        IpAddr::V6(v6) => v6
            .octets()
            .to_vec(),
    }
}
