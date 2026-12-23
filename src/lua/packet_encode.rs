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

/// Encodes common IPv4 header fields from either [`Ipv4Header`] or [`Ipv4HeaderView`].
macro_rules! encode_ipv4 {
    ($lua:expr, $ip:expr, $options:expr) => {{
        let ip = $ip;
        let options: &[u8] = $options;
        let tbl = $lua.create_table_with_capacity(0, 12)?;
        tbl.raw_set("ip_v", ip.version)?;
        tbl.raw_set("ip_hl", ip.header_len)?;
        tbl.raw_set("ip_tos", ip.tos)?;
        tbl.raw_set("ip_len", ip.total_len)?;
        tbl.raw_set("ip_id", ip.id)?;
        tbl.raw_set("ip_off", ip.frag_off)?;
        tbl.raw_set("ip_ttl", ip.ttl)?;
        tbl.raw_set("ip_p", ip.protocol)?;
        tbl.raw_set("ip_sum", ip.checksum)?;
        tbl.raw_set("ip_src", $lua.create_string(ip.src)?)?;
        tbl.raw_set("ip_dst", $lua.create_string(ip.dst)?)?;
        if !options.is_empty()
        {
            tbl.raw_set("options", $lua.create_string(options)?)?;
        }
        mlua::Result::Ok(tbl)
    }};
}

/// Serializes an [`Ipv4Header`] into a `zapret2`-compatible Lua `ip` table.
pub fn ipv4_to_lua(lua: &Lua, ip: &Ipv4Header) -> mlua::Result<Table>
{
    encode_ipv4!(lua, ip, &ip.options)
}

/// Serializes normalized IPv6 extension headers into a Lua `exthdr` array table.
fn encode_ipv6_exthdrs(lua: &Lua, exthdr: &[Ipv6ExtHeader]) -> mlua::Result<Table>
{
    let ext_arr = lua.create_table_with_capacity(exthdr.len(), 0)?;
    for (idx, ext) in exthdr
        .iter()
        .enumerate()
    {
        let item = lua.create_table_with_capacity(0, 3)?;
        item.raw_set("type", ext.header_type)?;
        item.raw_set("next", ext.next_header)?;
        item.raw_set("data", lua.create_string(&ext.data)?)?;
        ext_arr.raw_set(idx + 1, item)?;
    }
    Ok(ext_arr)
}

/// Encodes common IPv6 header fields from either [`Ipv6Header`] or [`Ipv6HeaderView`].
macro_rules! encode_ipv6 {
    ($lua:expr, $ip6:expr, $payload_len:expr, $exthdr:expr) => {{
        let ip6 = $ip6;
        let payload_len: Option<u16> = $payload_len;
        let tbl = $lua.create_table_with_capacity(0, 7)?;
        tbl.raw_set("ip6_flow", i64::from(ip6.flow))?;
        tbl.raw_set("ip6_plen", i64::from(payload_len.unwrap_or(0)))?;
        tbl.raw_set("ip6_nxt", ip6.next_header)?;
        tbl.raw_set("ip6_hlim", ip6.hop_limit)?;
        tbl.raw_set("ip6_src", $lua.create_string(ip6.src)?)?;
        tbl.raw_set("ip6_dst", $lua.create_string(ip6.dst)?)?;
        tbl.raw_set("exthdr", encode_ipv6_exthdrs($lua, $exthdr)?)?;
        mlua::Result::Ok(tbl)
    }};
}

/// Serializes an [`Ipv6Header`] and its `exthdr` list into a Lua `ip6` table.
pub fn ipv6_to_lua(lua: &Lua, ip6: &Ipv6Header) -> mlua::Result<Table>
{
    encode_ipv6!(lua, ip6, ip6.payload_len, &ip6.exthdr)
}

/// Serializes a borrowed [`Ipv6HeaderView`] into Lua without walking when no extension headers exist.
fn ipv6_view_to_lua(lua: &Lua, ip6: &Ipv6HeaderView<'_>) -> mlua::Result<Table>
{
    let walked = (ip6
        .l3_raw
        .len()
        > IP6_BASE_LEN)
        .then(|| walk_ipv6_exthdrs(ip6.l3_raw));
    let exthdr = walked
        .as_ref()
        .map_or(&[][..], |w| &w.exthdrs);
    encode_ipv6!(lua, ip6, Some(ip6.payload_len), exthdr)
}

/// Encodes decoded TCP options into a Lua array table.
fn encode_tcp_options(lua: &Lua, options: &[TcpOption]) -> mlua::Result<Table>
{
    let opts = lua.create_table_with_capacity(options.len(), 0)?;
    for (idx, opt) in options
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
    Ok(opts)
}

/// Encodes common TCP header fields from either [`TcpHeader`] or [`TcpHeaderView`].
macro_rules! encode_tcp {
    ($lua:expr, $tcp:expr, $options:expr) => {{
        let tcp = $tcp;
        let tbl = $lua.create_table_with_capacity(0, 11)?;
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
        tbl.raw_set("options", encode_tcp_options($lua, $options)?)?;
        Ok(tbl)
    }};
}

/// Serializes a [`TcpHeader`] into a Lua `tcp` table.
pub fn tcp_to_lua(lua: &Lua, tcp: &TcpHeader) -> mlua::Result<Table>
{
    encode_tcp!(lua, tcp, &tcp.options)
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
    encode_tcp!(lua, tcp, &parsed_opts)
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
        tbl.raw_set("ip", encode_ipv4!(lua, ip, ip.options)?)?;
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
