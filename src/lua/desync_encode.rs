//! Serializers building `zapret2`-compatible Lua `desync`, `arg`, `range`, and `payload` tables.

/// Ordered map storing per-action string parameters (`desync.arg`).
use std::collections::BTreeMap;

/// Core `mlua` types for Lua state access, registry caching, string handles, tables, and values.
use mlua::{Lua, LuaString, RegistryKey, Table, Value};

/// Profile, L7 payload/protocol, and packet range types serialized into Lua tables.
use crate::config::{DesyncProfile, L7Payload, L7Proto, PacketPos, PacketRange, l7_payload_names};
/// Conntrack entry and bidirectional position types serialized into `desync.track`.
use crate::conntrack::{CtrackEntry, CtrackPosition, CtrackPositions};
/// Packet dissection to Lua table serializers returning shared `payload` string handles.
use crate::lua::packet_encode::{dissect_to_lua_with_payload, dissect_view_to_lua_with_payload};
/// Default fallback TCP MSS constant (`DEFAULT_MSS` = 1220) and TCP protocol number.
use crate::packet::constants::{DEFAULT_MSS, IPPROTO_TCP};
/// Parsed wire packet representation and zero-copy borrowed view passed into `desync.dis`.
use crate::packet::{DissectedPacket, DissectedPacketView};

/// Formats a unique instance identifier matching `desync_instance` in `zapret2/nfq2/lua.c`.
pub fn desync_instance_name(func: &str, profile_n: u32, func_n: u32) -> String
{
    format!("{func}_{profile_n}_{func_n}")
}

/// Serializes one [`PacketPos`] into `{ mode = <char>, pos = <u32> }`.
fn packet_pos_to_lua(lua: &Lua, pos: PacketPos) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 2)?;
    let mut mode_buf = [0u8; 4];
    let mode_str: &str = pos
        .mode
        .as_char()
        .encode_utf8(&mut mode_buf);
    tbl.raw_set("mode", mode_str)?;
    tbl.raw_set("pos", i64::from(pos.pos))?;
    Ok(tbl)
}

/// Serializes a [`PacketRange`] into `{ upper_cutoff, from, to }` matching `lua_pushf_range`.
pub fn packet_range_to_lua(lua: &Lua, range: PacketRange) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 3)?;
    tbl.raw_set("upper_cutoff", range.upper_cutoff)?;
    tbl.raw_set("from", packet_pos_to_lua(lua, range.from)?)?;
    tbl.raw_set("to", packet_pos_to_lua(lua, range.to)?)?;
    Ok(tbl)
}

/// Builds `{ [payload_name] = true }` matching `luacall_execution_plan`'s `payload` field.
pub fn payload_mask_to_lua_table(lua: &Lua, mask: u64) -> mlua::Result<Table>
{
    let names = l7_payload_names(mask);
    let tbl = lua.create_table_with_capacity(0, names.len())?;
    for name in names
    {
        tbl.raw_set(name, true)?;
    }
    Ok(tbl)
}

/// Resolves `name` from `desync_tbl` first, falling back to Lua `_G`, matching `lua_push_blob`.
fn lookup_blob_value(lua: &Lua, desync_tbl: Option<&Table>, name: &str) -> mlua::Result<Value>
{
    if let Some(desync) = desync_tbl
    {
        let val = desync.get::<Value>(name)?;
        if !val.is_nil()
        {
            return Ok(val);
        }
    }
    lua.globals()
        .get::<Value>(name)
}

/// Computes raw byte length of a Lua value for `#blob` substitution (`lua_rawlen` semantics).
fn blob_byte_len(val: &Value) -> usize
{
    match val
    {
        Value::String(s) => s
            .as_bytes()
            .len(),
        Value::Integer(i) => i
            .to_string()
            .len(),
        Value::Number(n) => n
            .to_string()
            .len(),
        Value::Table(t) => t.raw_len(),
        _ => 0,
    }
}

/// Pre-builds a static `desync.arg` Lua table handle when no value uses `%blob` or `#blob`.
pub(crate) fn compile_static_action_args(
    lua: &Lua,
    args: &BTreeMap<String, String>,
) -> mlua::Result<Option<RegistryKey>>
{
    let has_dynamic = args
        .values()
        .any(|v| v.starts_with('%') || v.starts_with('#'));
    if has_dynamic
    {
        return Ok(None);
    }
    let Some(tbl) = build_action_args_table(lua, args, None, true)?
    else
    {
        return Ok(None);
    };
    Ok(Some(lua.create_registry_value(tbl)?))
}

/// Resolves and stores a substituted `%blob` value into `tbl[key]`, returning `false` if missing.
fn store_substituted_blob(
    lua: &Lua,
    tbl: &Table,
    key: &str,
    desync_tbl: Option<&Table>,
    blob_name: &str,
    as_len: bool,
) -> mlua::Result<bool>
{
    let blob_val = lookup_blob_value(lua, desync_tbl, blob_name)?;
    if blob_val.is_nil()
    {
        eprintln!("blob '{blob_name}' unavailable");
        return Ok(false);
    }
    if as_len
    {
        let len = blob_byte_len(&blob_val);
        tbl.raw_set(key, len.to_string())?;
    }
    else
    {
        match blob_val
        {
            Value::Integer(i) => tbl.raw_set(key, i.to_string())?,
            Value::Number(n) => tbl.raw_set(key, n.to_string())?,
            other => tbl.raw_set(key, other)?,
        }
    }
    Ok(true)
}

/// Builds a Lua `arg` table with optional `%blob` and `#blob` substitution (`lua_pushf_args`).
///
/// Returns `Ok(None)` when a referenced `%blob` or `#blob` variable is missing from both
/// `desync_tbl` and Lua `_G`.
pub fn build_action_args_table(
    lua: &Lua,
    args: &BTreeMap<String, String>,
    desync_tbl: Option<&Table>,
    subst_prefix: bool,
) -> mlua::Result<Option<Table>>
{
    let tbl = lua.create_table_with_capacity(0, args.len())?;

    for (key, val) in args
    {
        if !subst_prefix
        {
            tbl.raw_set(key.as_str(), val.as_str())?;
            continue;
        }

        if val.starts_with("\\%") || val.starts_with("\\#")
        {
            tbl.raw_set(key.as_str(), &val[1..])?;
        }
        else if let Some(blob_name) = val.strip_prefix('%')
        {
            if !store_substituted_blob(lua, &tbl, key.as_str(), desync_tbl, blob_name, false)?
            {
                return Ok(None);
            }
        }
        else if let Some(blob_name) = val.strip_prefix('#')
        {
            if !store_substituted_blob(lua, &tbl, key.as_str(), desync_tbl, blob_name, true)?
            {
                return Ok(None);
            }
        }
        else
        {
            tbl.raw_set(key.as_str(), val.as_str())?;
        }
    }

    Ok(Some(tbl))
}

/// Packet dissection input accepted by [`DesyncTableInput`] for owned or zero-copy encoding.
#[derive(Clone, Copy)]
pub enum DissectSource<'a>
{
    /// Pre-materialized heap packet dissection.
    Owned(&'a DissectedPacket),
    /// Borrowed zero-copy dissection view encoded directly into Lua without intermediate Vecs.
    View(&'a DissectedPacketView<'a>),
}

/// Input packet, profile, and optional conntrack/reassembly state serialized into `desync`.
pub struct DesyncTableInput<'a>
{
    /// Dissected wire packet or borrowed view serialized into `desync.dis`.
    pub dis: DissectSource<'a>,
    /// Matched desync profile supplying `profile_n`, `profile_name`, and `cookie`.
    pub profile: &'a DesyncProfile,
    /// `true` for inbound packets (`outgoing = false`), `false` for outbound packets.
    pub incoming: bool,
    /// Incoming network interface name, if known.
    pub ifin: Option<&'a str>,
    /// Outgoing network interface name, if known.
    pub ifout: Option<&'a str>,
    /// Firewall mark attached to the packet (`desync.fwmark`).
    pub fwmark: u32,
    /// Remote peer IPv4 address for `desync.target.ip`, when L3 is IPv4.
    pub target_ip4: Option<[u8; 4]>,
    /// Remote peer IPv6 address for `desync.target.ip6`, when L3 is IPv6.
    pub target_ip6: Option<[u8; 16]>,
    /// Remote peer transport port for `desync.target.port` (`0` omits field).
    pub target_port: u16,
    /// L7 payload classification name (`desync.l7payload`).
    pub l7payload: L7Payload,
    /// L7 protocol classification name (`desync.l7proto`).
    pub l7proto: L7Proto,
    /// Optional conntrack entry backing `desync.track`.
    pub track: Option<&'a mut CtrackEntry>,
    /// Optional frozen position snapshot overriding `track.pos` during replay.
    pub tpos: Option<&'a CtrackPositions>,
    /// Logical reverse flag (`direct_is_server`) controlling `track.pos.direct`/`reverse` aliasing.
    pub b_reverse: bool,
    /// Zero-based replay index within an active delayed-packet replay batch.
    pub replay_piece: usize,
    /// Total packets in the delayed replay batch (`0` when not replaying).
    pub replay_piece_count: usize,
    /// Byte offset within the reassembled stream corresponding to this segment (`reasm_offset`).
    pub reasm_offset: usize,
    /// Contiguous segment or reassembled client payload slice (`desync.reasm_data`).
    pub reasm_data: Option<&'a [u8]>,
    /// Decrypted QUIC handshake slice (`desync.decrypt_data`), when available.
    pub decrypt_data: Option<&'a [u8]>,
}

/// Encoded `desync.dis` Lua table alongside shared payload string metadata.
struct EncodedDis<'a>
{
    /// Encoded `desync.dis` Lua table.
    tbl: Table,
    /// Shared Lua string handle for `dis.payload` when non-empty.
    payload_lua: Option<LuaString>,
    /// Borrowed payload byte slice matched against `reasm_data` to skip duplicate allocation.
    payload_bytes: Option<&'a [u8]>,
    /// True when the dissected packet includes a TCP header.
    has_tcp: bool,
}

/// Encodes `dis` into [`EncodedDis`].
fn encode_dis_source<'a>(lua: &Lua, dis: DissectSource<'a>) -> mlua::Result<EncodedDis<'a>>
{
    match dis
    {
        DissectSource::Owned(owned) =>
        {
            let (tbl, payload_lua) = dissect_to_lua_with_payload(lua, owned)?;
            Ok(EncodedDis {
                tbl,
                payload_lua,
                payload_bytes: owned
                    .payload
                    .as_deref(),
                has_tcp: owned
                    .tcp
                    .is_some(),
            })
        }
        DissectSource::View(view) =>
        {
            let (tbl, payload_lua) = dissect_view_to_lua_with_payload(lua, view)?;
            let payload_bytes = (view
                .ip
                .is_some()
                || view
                    .ip6
                    .is_some())
            .then_some(view.payload);
            Ok(EncodedDis {
                tbl,
                payload_lua,
                payload_bytes,
                has_tcp: view
                    .tcp
                    .is_some(),
            })
        }
    }
}

/// Populates `reasm_data`, `decrypt_data`, and `tcp_mss` fields on `desync`.
fn set_reasm_and_mss_fields(
    lua: &Lua,
    tbl: &Table,
    input: &DesyncTableInput<'_>,
    enc: &EncodedDis<'_>,
) -> mlua::Result<()>
{
    tbl.raw_set("reasm_offset", i64::try_from(input.reasm_offset).unwrap_or(i64::MAX))?;
    if let Some(bytes) = input.reasm_data
    {
        if let Some(ref p_str) = enc.payload_lua
            && enc.payload_bytes == Some(bytes)
        {
            tbl.raw_set("reasm_data", p_str)?;
        }
        else
        {
            tbl.raw_set("reasm_data", lua.create_string(bytes)?)?;
        }
    }
    if let Some(bytes) = input.decrypt_data
    {
        tbl.raw_set("decrypt_data", lua.create_string(bytes)?)?;
    }
    if enc.has_tcp
    {
        let positions = input
            .tpos
            .or_else(|| {
                input
                    .track
                    .as_deref()
                    .map(|e| &e.pos)
            });
        let mss = match positions
        {
            Some(tp) if tp.client.mss != 0 && tp.server.mss != 0 => i64::from(
                tp.client
                    .mss
                    .min(tp.server.mss),
            ),
            _ => i64::from(DEFAULT_MSS),
        };
        tbl.raw_set("tcp_mss", mss)?;
    }
    Ok(())
}

/// Builds the base `desync` Lua table shared across all action invocations for one packet.
pub fn build_desync_table(lua: &Lua, input: &mut DesyncTableInput<'_>) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 18)?;
    let enc = encode_dis_source(lua, input.dis)?;
    tbl.raw_set("dis", &enc.tbl)?;
    match input
        .track
        .as_deref_mut()
    {
        Some(entry) =>
        {
            tbl.raw_set("track", ctrack_to_lua(lua, entry, input.tpos, input.b_reverse)?)?;
        }
        None => tbl.raw_set("track", Value::Nil)?,
    }
    tbl.raw_set(
        "profile_n",
        i64::from(
            input
                .profile
                .index,
        ),
    )?;
    if let Some(name) = &input
        .profile
        .name
    {
        tbl.raw_set("profile_name", name.as_str())?;
    }
    if let Some(cookie) = &input
        .profile
        .cookie
    {
        tbl.raw_set("cookie", cookie.as_str())?;
    }
    tbl.raw_set("outgoing", !input.incoming)?;
    if let Some(ifin) = input
        .ifin
        .filter(|s| !s.is_empty())
    {
        tbl.raw_set("ifin", ifin)?;
    }
    if let Some(ifout) = input
        .ifout
        .filter(|s| !s.is_empty())
    {
        tbl.raw_set("ifout", ifout)?;
    }
    tbl.raw_set("fwmark", i64::from(input.fwmark))?;

    let target = lua.create_table_with_capacity(0, 3)?;
    if input.target_port != 0
    {
        target.raw_set("port", i64::from(input.target_port))?;
    }
    if let Some(ip4) = input.target_ip4
    {
        target.raw_set("ip", lua.create_string(ip4)?)?;
    }
    if let Some(ip6) = input.target_ip6
    {
        target.raw_set("ip6", lua.create_string(ip6)?)?;
    }
    tbl.raw_set("target", target)?;

    let is_replay = input.replay_piece_count != 0;
    tbl.raw_set("replay", is_replay)?;
    if is_replay
    {
        let piece_one_based = input
            .replay_piece
            .saturating_add(1);
        tbl.raw_set("replay_piece", i64::try_from(piece_one_based).unwrap_or(i64::MAX))?;
        tbl.raw_set("replay_piece_count", i64::try_from(input.replay_piece_count).unwrap_or(i64::MAX))?;
        tbl.raw_set("replay_piece_last", piece_one_based >= input.replay_piece_count)?;
    }
    tbl.raw_set(
        "l7payload",
        input
            .l7payload
            .as_str(),
    )?;
    tbl.raw_set(
        "l7proto",
        input
            .l7proto
            .as_str(),
    )?;
    set_reasm_and_mss_fields(lua, &tbl, input, &enc)?;

    Ok(tbl)
}

/// Serializes one endpoint direction (`client` or `server`) into a Lua table (`lua_pushf_ctrack_pos`).
pub fn ctrack_pos_to_lua(lua: &Lua, pos: &CtrackPosition, ipproto: u8) -> mlua::Result<Table>
{
    let tbl = lua.create_table_with_capacity(0, 5)?;
    tbl.raw_set("pcounter", i64::try_from(pos.pcounter).unwrap_or(i64::MAX))?;
    tbl.raw_set("pdcounter", i64::try_from(pos.pdcounter).unwrap_or(i64::MAX))?;
    tbl.raw_set("pbcounter", i64::try_from(pos.pbcounter).unwrap_or(i64::MAX))?;
    if pos.ip6flow != 0
    {
        tbl.raw_set("ip6_flow", i64::from(pos.ip6flow))?;
    }

    if ipproto == IPPROTO_TCP
    {
        let tcp = lua.create_table_with_capacity(0, 11)?;
        tcp.raw_set("seq0", i64::from(pos.seq0))?;
        tcp.raw_set("seq", i64::from(pos.seq_last))?;
        tcp.raw_set("rseq", i64::from(pos.rseq()))?;
        tcp.raw_set("rseq_over_2G", pos.rseq_over_2g)?;
        tcp.raw_set("pos", i64::from(pos.rel_pos()))?;
        tcp.raw_set("uppos", i64::from(pos.rel_uppos()))?;
        tcp.raw_set("uppos_prev", i64::from(pos.rel_uppos_prev()))?;
        tcp.raw_set("winsize", i64::from(pos.winsize))?;
        tcp.raw_set("winsize_calc", i64::from(pos.winsize_calc))?;
        tcp.raw_set("scale", i64::from(pos.scale))?;
        tcp.raw_set("mss", i64::from(pos.mss))?;
        tbl.raw_set("tcp", tcp)?;
    }

    Ok(tbl)
}

/// Serializes a [`CtrackEntry`] (optionally using a frozen replay [`CtrackPositions`] snapshot) into
/// `desync.track`, matching `lua_push_ctrack` in `zapret2/nfq2/lua.c:1722-1777`.
///
/// When `direct_is_server` is `true` (`params.server ^ bIncoming`), `pos.direct` aliases
/// `pos.server` and `pos.reverse` aliases `pos.client`; otherwise they alias `client` and `server`.
pub fn ctrack_to_lua(
    lua: &Lua,
    entry: &mut CtrackEntry,
    tpos_override: Option<&CtrackPositions>,
    direct_is_server: bool,
) -> mlua::Result<Table>
{
    let state_tbl: Value = {
        let state_key = entry.ensure_lua_state(lua)?;
        lua.registry_value(state_key)?
    };
    let tpos = tpos_override.unwrap_or(&entry.pos);
    let tbl = lua.create_table_with_capacity(0, 9)?;

    if entry.incoming_ttl != 0
    {
        tbl.raw_set("incoming_ttl", i64::from(entry.incoming_ttl))?;
    }
    tbl.raw_set(
        "l7proto",
        entry
            .l7proto
            .as_str(),
    )?;
    match &entry.hostname
    {
        Some(host) =>
        {
            tbl.raw_set("hostname", host.as_str())?;
            tbl.raw_set("hostname_is_ip", entry.hostname_is_ip)?;
        }
        None =>
        {
            tbl.raw_set("hostname", Value::Nil)?;
        }
    }

    tbl.raw_set("lua_state", state_tbl)?;
    tbl.raw_set("lua_in_cutoff", entry.lua_in_cutoff)?;
    tbl.raw_set("lua_out_cutoff", entry.lua_out_cutoff)?;
    tbl.raw_set(
        "t_start",
        entry
            .t_start
            .as_secs_f64(),
    )?;

    let pos_tbl = lua.create_table_with_capacity(0, 5)?;
    pos_tbl.raw_set(
        "dt",
        tpos.t_last
            .elapsed_secs_f64(entry.t_start),
    )?;

    let client_tbl = ctrack_pos_to_lua(lua, &tpos.client, tpos.ipproto)?;
    let server_tbl = ctrack_pos_to_lua(lua, &tpos.server, tpos.ipproto)?;
    pos_tbl.raw_set("client", client_tbl.clone())?;
    pos_tbl.raw_set("server", server_tbl.clone())?;
    if direct_is_server
    {
        pos_tbl.raw_set("direct", server_tbl)?;
        pos_tbl.raw_set("reverse", client_tbl)?;
    }
    else
    {
        pos_tbl.raw_set("direct", client_tbl)?;
        pos_tbl.raw_set("reverse", server_tbl)?;
    }

    tbl.raw_set("pos", pos_tbl)?;
    Ok(tbl)
}
