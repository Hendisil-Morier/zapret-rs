//! Linux Wi-Fi SSID (`AF_NETLINK` `nl80211`) and default-gateway MAC (`/proc/net/{route,arp}`) probes.

/// Ordered lookup maps and route-metric sorting for merging wireless and neighbor-table entries.
use std::collections::{BTreeMap, HashMap};
/// C-string interface name conversion (`if_nametoindex`).
use std::ffi::CString;
/// Reading kernel `/proc/net/route` and `/proc/net/arp` tables cleanly.
use std::fs;
/// Gateway IPv4 matching between routing and ARP tables.
use std::net::Ipv4Addr;
/// Safe socket FD lifecycle for temporary `NETLINK_GENERIC` queries.
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Gateway MAC parser shared with network filter rules.
use crate::config::parse_mac_address;
/// Unified OS-agnostic network identity snapshot structs.
use crate::rawsend::net_identity::{InterfaceNetworkInfo, NetworkSnapshot};

/// Generic netlink controller family ID (`GENL_ID_CTRL`).
const GENL_ID_CTRL: u16 = 16;
/// Generic netlink `GETFAMILY` command (`CTRL_CMD_GETFAMILY`).
const CTRL_CMD_GETFAMILY: u8 = 3;
/// Generic netlink attribute carrying resolved numeric family ID (`CTRL_ATTR_FAMILY_ID`).
const CTRL_ATTR_FAMILY_ID: u16 = 1;
/// Generic netlink attribute carrying controller family string name (`CTRL_ATTR_FAMILY_NAME`).
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

/// `nl80211` command listing wireless interfaces (`NL80211_CMD_GET_INTERFACE`).
const NL80211_CMD_GET_INTERFACE: u8 = 5;
/// `nl80211` command dumping cached BSS scan entries (`NL80211_CMD_GET_SCAN`).
const NL80211_CMD_GET_SCAN: u8 = 32;
/// `nl80211` interface index attribute (`NL80211_ATTR_IFINDEX`).
const NL80211_ATTR_IFINDEX: u16 = 3;
/// `nl80211` interface name attribute (`NL80211_ATTR_IFNAME`).
const NL80211_ATTR_IFNAME: u16 = 4;
/// `nl80211` legacy inline SSID attribute omitted on kernels >= 5.19 (`NL80211_ATTR_SSID`).
const NL80211_ATTR_SSID: u16 = 52;
/// `nl80211` nested BSS description container (`NL80211_ATTR_BSS`).
const NL80211_ATTR_BSS: u16 = 47;
/// `nl80211` raw IEEE 802.11 Information Elements payload (`NL80211_BSS_INFORMATION_ELEMENTS`).
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
/// `nl80211` current BSS connection status enum (`NL80211_BSS_STATUS`).
const NL80211_BSS_STATUS: u16 = 9;
/// `nl80211` raw Beacon IEEE 802.11 Information Elements fallback (`NL80211_BSS_BEACON_IES`).
const NL80211_BSS_BEACON_IES: u16 = 11;
/// BSS statuses representing an actively joined wireless network (`AUTHENTICATED`, `ASSOCIATED`, `IBSS_JOINED`).
const BSS_STATUS_AUTHENTICATED: u32 = 0;
const BSS_STATUS_ASSOCIATED: u32 = 1;
const BSS_STATUS_IBSS_JOINED: u32 = 2;

/// Netlink single-message request flag (`NLM_F_REQUEST`) without trailing `NLM_F_ACK` packets.
const NLM_REQ: u16 = libc::NLM_F_REQUEST as u16;
/// Netlink multipart dump request flags (`NLM_F_REQUEST | NLM_F_DUMP`).
const NLM_REQ_DUMP: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
/// 64 KiB receive buffer capacity preventing kernel datagram truncation on dense Wi-Fi 6/7 scan dumps.
const GENL_RECV_BUF_LEN: usize = 65_536;
/// 4-byte Netlink message and attribute alignment helper.
const fn nla_align(len: usize) -> usize
{
    (len + 3) & !3
}

/// Netlink header length (`16` bytes) + generic netlink header length (`4` bytes).
const GENL_HDR_OFFSET: usize = 20;

/// Single parsed netlink attribute header + payload slice.
struct NetlinkAttr<'a>
{
    /// Attribute identifier (`nla_type & NLA_TYPE_MASK`).
    kind: u16,
    /// Borrowed payload slice excluding the 4-byte `nlattr` header.
    payload: &'a [u8],
}

/// Iterates valid 4-byte-aligned Netlink attributes across `buf`.
fn parse_nlattrs(mut buf: &[u8]) -> Vec<NetlinkAttr<'_>>
{
    let mut out = Vec::new();
    while buf.len() >= 4
    {
        let nla_len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let nla_type = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3FFF;
        if nla_len < 4 || nla_len > buf.len()
        {
            break;
        }
        out.push(NetlinkAttr { kind: nla_type, payload: &buf[4..nla_len] });
        let adv = nla_align(nla_len).min(buf.len());
        buf = &buf[adv..];
    }
    out
}

/// Extracts IEEE 802.11 Information Element `target_id` (tag `0` for SSID) from a scan IE buffer.
pub fn find_ieee80211_ie(mut ies: &[u8], target_id: u8) -> Option<&[u8]>
{
    while ies.len() >= 2
    {
        let id = ies[0];
        let len = usize::from(ies[1]);
        if ies.len() < 2 + len
        {
            break;
        }
        if id == target_id
        {
            return Some(&ies[2..2 + len]);
        }
        ies = &ies[2 + len..];
    }
    None
}

/// Decodes a non-empty SSID byte slice from IE element `0` (ignoring all-zero hidden SSIDs).
pub fn decode_ssid_bytes(bytes: &[u8]) -> Option<String>
{
    let trimmed_len = bytes
        .len()
        .min(32);
    let slice = &bytes[..trimmed_len];
    if slice.is_empty()
        || slice
            .iter()
            .all(|&b| b == 0)
    {
        return None;
    }
    let clean = String::from_utf8_lossy(slice)
        .trim_end_matches('\0')
        .to_owned();
    (!clean.is_empty()).then_some(clean)
}

/// Decodes a native-endian 32-bit netlink integer payload when at least 4 bytes are present.
fn parse_attr_u32(payload: &[u8]) -> Option<u32>
{
    let bytes: [u8; 4] = payload
        .get(..4)?
        .try_into()
        .ok()?;
    Some(u32::from_ne_bytes(bytes))
}

/// Parses `NL80211_CMD_GET_INTERFACE` attribute payload into `(ifindex, ifname, optional_ssid)`.
pub fn parse_nl80211_interface_attrs(attrs_buf: &[u8]) -> Option<(u32, String, Option<String>)>
{
    let mut ifindex = 0u32;
    let mut ifname = String::new();
    let mut ssid = None;
    for attr in parse_nlattrs(attrs_buf)
    {
        match attr.kind
        {
            NL80211_ATTR_IFINDEX =>
            {
                if let Some(idx) = parse_attr_u32(attr.payload)
                {
                    ifindex = idx;
                }
            }
            NL80211_ATTR_IFNAME =>
            {
                let nul_end = attr
                    .payload
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(
                        attr.payload
                            .len(),
                    );
                ifname = String::from_utf8_lossy(&attr.payload[..nul_end]).into_owned();
            }
            NL80211_ATTR_SSID =>
            {
                ssid = decode_ssid_bytes(attr.payload);
            }
            _ =>
            {}
        }
    }
    (ifindex != 0 && !ifname.is_empty()).then_some((ifindex, ifname, ssid))
}

/// Parses one `NL80211_CMD_GET_SCAN` message payload, returning `(ifindex, associated_ssid)` when joined.
pub fn parse_nl80211_scan_attrs(attrs_buf: &[u8]) -> Option<(u32, String)>
{
    let mut ifindex = 0u32;
    let mut bss_bytes: Option<&[u8]> = None;
    for attr in parse_nlattrs(attrs_buf)
    {
        if attr.kind == NL80211_ATTR_IFINDEX
        {
            ifindex = parse_attr_u32(attr.payload).unwrap_or(ifindex);
        }
        else if attr.kind == NL80211_ATTR_BSS
        {
            bss_bytes = Some(attr.payload);
        }
    }
    let nested = parse_nlattrs(bss_bytes?);
    let associated = nested
        .iter()
        .any(|a| {
            if a.kind == NL80211_BSS_STATUS && a.payload.len() >= 4
            {
                let status = u32::from_ne_bytes([a.payload[0], a.payload[1], a.payload[2], a.payload[3]]);
                matches!(status, BSS_STATUS_AUTHENTICATED | BSS_STATUS_ASSOCIATED | BSS_STATUS_IBSS_JOINED)
            }
            else
            {
                false
            }
        });
    if !associated
    {
        return None;
    }
    let ssid = [NL80211_BSS_INFORMATION_ELEMENTS, NL80211_BSS_BEACON_IES]
        .into_iter()
        .find_map(|kind| {
            let ies = nested
                .iter()
                .find(|a| a.kind == kind)?
                .payload;
            decode_ssid_bytes(find_ieee80211_ie(ies, 0)?)
        })?;
    Some((ifindex, ssid))
}

/// Parses default routes (`Destination == 00000000 && Mask == 00000000`) from `/proc/net/route`.
pub fn parse_proc_net_route(content: &str) -> Vec<(String, Ipv4Addr, u32)>
{
    let mut out = Vec::new();
    for line in content
        .lines()
        .skip(1)
    {
        let cols: Vec<&str> = line
            .split_whitespace()
            .collect();
        if cols.len() < 8
        {
            continue;
        }
        if cols[1] != "00000000" || cols[7] != "00000000"
        {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16)
        else
        {
            continue;
        };
        // Require RTF_UP (0x1); skip down routes cleanly.
        if (flags & 0x1) == 0
        {
            continue;
        }
        let Ok(gw_raw) = u32::from_str_radix(cols[2], 16)
        else
        {
            continue;
        };
        let metric = cols[6]
            .parse::<u32>()
            .unwrap_or(u32::MAX);
        out.push((cols[0].to_owned(), Ipv4Addr::from(gw_raw.to_ne_bytes()), metric));
    }
    out.sort_by_key(|(_, _, metric)| *metric);
    out
}

/// Parses ARP neighbor entries `(iface, ipv4, mac)` from `/proc/net/arp`, skipping incomplete rows.
pub fn parse_proc_net_arp(content: &str) -> Vec<(String, Ipv4Addr, [u8; 6])>
{
    let mut out = Vec::new();
    for line in content
        .lines()
        .skip(1)
    {
        let cols: Vec<&str> = line
            .split_whitespace()
            .collect();
        if cols.len() < 6
        {
            continue;
        }
        if cols[2] == "0x0"
        {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>()
        else
        {
            continue;
        };
        let Ok(mac) = parse_mac_address(cols[3])
        else
        {
            continue;
        };
        if mac == [0u8; 6]
        {
            continue;
        }
        out.push((cols[5].to_owned(), ip, mac));
    }
    out
}

/// Appends one netlink attribute `(kind, payload)` padded to a 4-byte boundary into `buf`.
fn push_nlattr(buf: &mut Vec<u8>, kind: u16, payload: &[u8])
{
    let total_len = 4 + payload.len();
    buf.extend_from_slice(&(total_len as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nla_align(total_len) - total_len;
    buf.resize(buf.len() + pad, 0);
}

/// Opens and binds a `NETLINK_GENERIC` raw socket with short send/recv timeouts so probes never block.
fn open_genl_socket() -> Option<OwnedFd>
{
    // SAFETY: Standard Linux `AF_NETLINK` socket creation with `SOCK_CLOEXEC`.
    let raw =
        unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_GENERIC) };
    if raw < 0
    {
        return None;
    }
    // SAFETY: `raw` is a newly created descriptor exclusively owned by `OwnedFd`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let tv = libc::timeval { tv_sec: 0, tv_usec: 150_000 };
    // SAFETY: Setting 150 ms `SO_RCVTIMEO`/`SO_SNDTIMEO` avoids stalling the packet loop.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // SAFETY: Zeroed `sockaddr_nl` binds kernel-assigned pid for netlink unicast replies.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `addr` points to an initialized `sockaddr_nl`.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 { None } else { Some(fd) }
}

/// Outcome after scanning one received `AF_NETLINK` datagram for a specific `seq` transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenlBatchOutcome
{
    /// Keep reading subsequent datagrams (`NLMSG_DONE`, `NLMSG_ERROR`, or target `seq` not reached yet).
    Continue,
    /// Transaction reached a terminal frame (`true` on complete reply / ACK, `false` on error / malformed frame).
    Done(bool),
}

/// Evaluates `nlmsgerr.error` inside an `NLMSG_ERROR` frame, returning `true` only when `error == 0` (ACK).
fn is_nlmsg_ack(msg: &[u8]) -> bool
{
    parse_attr_u32(
        msg.get(16..20)
            .unwrap_or(&[]),
    ) == Some(0)
}

/// Dispatches one sequence-matched `nlmsghdr` slice, returning `Some(ok)` when terminal (`DONE` or `ERROR`).
fn inspect_genl_frame(msg: &[u8], msg_type: u16, on_msg: &mut impl FnMut(&[u8])) -> Option<bool>
{
    if msg_type == libc::NLMSG_DONE as u16
    {
        return Some(true);
    }
    if msg_type == libc::NLMSG_ERROR as u16
    {
        return Some(is_nlmsg_ack(msg));
    }
    if msg.len() >= GENL_HDR_OFFSET
    {
        on_msg(&msg[GENL_HDR_OFFSET..]);
    }
    None
}

/// Parses one received `AF_NETLINK` datagram for `expected_seq`, ignoring stale sequence IDs cleanly.
pub fn parse_genl_datagram(
    mut slice: &[u8],
    expected_seq: u32,
    nl_flags: u16,
    on_msg: &mut impl FnMut(&[u8]),
) -> GenlBatchOutcome
{
    let is_dump = (nl_flags & libc::NLM_F_DUMP as u16) != 0;
    let wants_ack = (nl_flags & libc::NLM_F_ACK as u16) != 0;
    let mut saw_seq = false;
    let mut saw_multi = false;

    while slice.len() >= 16
    {
        let msg_len = u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
        if !(16..=slice.len()).contains(&msg_len)
        {
            return GenlBatchOutcome::Done(false);
        }
        let msg_type = u16::from_ne_bytes([slice[4], slice[5]]);
        let msg_flags = u16::from_ne_bytes([slice[6], slice[7]]);
        let msg_seq = u32::from_ne_bytes([slice[8], slice[9], slice[10], slice[11]]);
        if msg_seq == expected_seq
        {
            saw_seq = true;
            saw_multi |= (msg_flags & libc::NLM_F_MULTI as u16) != 0;
            if let Some(ok) = inspect_genl_frame(&slice[..msg_len], msg_type, on_msg)
            {
                return GenlBatchOutcome::Done(ok);
            }
        }
        let adv = nla_align(msg_len).min(slice.len());
        slice = &slice[adv..];
    }

    if saw_seq && !is_dump && !wants_ack && !saw_multi
    {
        return GenlBatchOutcome::Done(true);
    }
    GenlBatchOutcome::Continue
}

/// Reusable `NETLINK_GENERIC` client tracking monotonic sequence numbers and a 64 KiB receive buffer.
pub struct GenlSocket
{
    /// Bound `AF_NETLINK` (`NETLINK_GENERIC`) raw socket descriptor.
    fd: OwnedFd,
    /// Monotonically incremented `nlmsg_seq` isolating back-to-back requests on `fd`.
    next_seq: u32,
    /// Reusable 64 KiB buffer sizing kernel dump batches without datagram truncation.
    recv_buf: Vec<u8>,
}

impl GenlSocket
{
    /// Opens a non-stalling `NETLINK_GENERIC` socket ready for sequential transactions.
    pub fn open() -> Option<Self>
    {
        Some(Self { fd: open_genl_socket()?, next_seq: 0, recv_buf: vec![0u8; GENL_RECV_BUF_LEN] })
    }

    /// Sends one generic netlink command with a fresh `nlmsg_seq` and streams matching payloads to `on_msg`.
    pub fn transact(
        &mut self,
        nl_type: u16,
        nl_flags: u16,
        cmd: u8,
        attr: Option<(u16, &[u8])>,
        mut on_msg: impl FnMut(&[u8]),
    ) -> bool
    {
        self.next_seq = self
            .next_seq
            .wrapping_add(1)
            .max(1);
        let seq = self.next_seq;

        let mut req = vec![0u8; GENL_HDR_OFFSET];
        req[4..6].copy_from_slice(&nl_type.to_ne_bytes());
        req[6..8].copy_from_slice(&nl_flags.to_ne_bytes());
        req[8..12].copy_from_slice(&seq.to_ne_bytes());
        req[16] = cmd;
        req[17] = 1;
        if let Some((kind, payload)) = attr
        {
            push_nlattr(&mut req, kind, payload);
        }
        let total = req.len() as u32;
        req[0..4].copy_from_slice(&total.to_ne_bytes());

        // SAFETY: `req` is a contiguous aligned netlink frame transmitted over `self.fd`.
        let sent = unsafe {
            libc::send(
                self.fd
                    .as_raw_fd(),
                req.as_ptr()
                    .cast(),
                req.len(),
                0,
            )
        };
        if sent < 0
        {
            return false;
        }

        loop
        {
            // SAFETY: `self.recv_buf` provides `GENL_RECV_BUF_LEN` writable bytes.
            let n = unsafe {
                libc::recv(
                    self.fd
                        .as_raw_fd(),
                    self.recv_buf
                        .as_mut_ptr()
                        .cast(),
                    self.recv_buf
                        .len(),
                    0,
                )
            };
            if n < 0
            {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                {
                    continue;
                }
                return false;
            }
            if n == 0
            {
                return false;
            }
            if let GenlBatchOutcome::Done(ok) =
                parse_genl_datagram(&self.recv_buf[..n as usize], seq, nl_flags, &mut on_msg)
            {
                return ok;
            }
        }
    }

    /// Resolves a generic-netlink family ID by NUL-terminated ASCII name (e.g. `b"nl80211\0"`).
    pub fn resolve_family(&mut self, family_name_nul: &[u8]) -> Option<u16>
    {
        let mut fam_id = None;
        self.transact(
            GENL_ID_CTRL,
            NLM_REQ,
            CTRL_CMD_GETFAMILY,
            Some((CTRL_ATTR_FAMILY_NAME, family_name_nul)),
            |attrs| {
                for attr in parse_nlattrs(attrs)
                {
                    if attr.kind == CTRL_ATTR_FAMILY_ID
                        && attr
                            .payload
                            .len()
                            >= 2
                    {
                        fam_id = Some(u16::from_ne_bytes([attr.payload[0], attr.payload[1]]));
                    }
                }
            },
        );
        fam_id
    }
}

/// Queries all active Linux wireless interface SSIDs via `nl80211` `GET_INTERFACE` + passive `GET_SCAN`.
pub fn probe_linux_wlans() -> HashMap<String, (u32, Option<String>)>
{
    let mut out = HashMap::new();
    let Some(mut sock) = GenlSocket::open()
    else
    {
        return out;
    };
    let Some(fam_id) = sock.resolve_family(b"nl80211\0")
    else
    {
        return out;
    };

    let mut parsed_ifaces = Vec::new();
    sock.transact(fam_id, NLM_REQ_DUMP, NL80211_CMD_GET_INTERFACE, None, |attrs| {
        if let Some(info) = parse_nl80211_interface_attrs(attrs)
        {
            parsed_ifaces.push(info);
        }
    });

    for (ifindex, ifname, inline_ssid) in parsed_ifaces
    {
        let mut resolved_ssid = inline_ssid;
        if resolved_ssid.is_none()
        {
            let idx_bytes = ifindex.to_ne_bytes();
            sock.transact(
                fam_id,
                NLM_REQ_DUMP,
                NL80211_CMD_GET_SCAN,
                Some((NL80211_ATTR_IFINDEX, &idx_bytes)),
                |attrs| {
                    if let Some((scan_idx, ssid)) = parse_nl80211_scan_attrs(attrs)
                        && scan_idx == ifindex
                    {
                        resolved_ssid = Some(ssid);
                    }
                },
            );
        }
        out.insert(ifname, (ifindex, resolved_ssid));
    }
    out
}

/// Probes active Linux Wi-Fi SSIDs, default routes, and gateway MACs into a [`NetworkSnapshot`].
pub fn probe_linux_network() -> NetworkSnapshot
{
    let wlans = probe_linux_wlans();
    let routes = fs::read_to_string("/proc/net/route")
        .map(|s| parse_proc_net_route(&s))
        .unwrap_or_default();
    let arp_entries = fs::read_to_string("/proc/net/arp")
        .map(|s| parse_proc_net_arp(&s))
        .unwrap_or_default();

    let arp_map: HashMap<(String, Ipv4Addr), [u8; 6]> = arp_entries
        .into_iter()
        .map(|(dev, ip, mac)| ((dev, ip), mac))
        .collect();

    let mut by_iface: BTreeMap<String, InterfaceNetworkInfo> = BTreeMap::new();
    for (ifname, (ifindex, ssid)) in wlans
    {
        by_iface.insert(
            ifname.clone(),
            InterfaceNetworkInfo { ifindex, ifname, ssid, gateway_mac: None, is_default_route: false },
        );
    }

    for (dev, gw_ip, _metric) in routes
    {
        let gw_mac = arp_map
            .get(&(dev.clone(), gw_ip))
            .copied();
        let entry = by_iface
            .entry(dev.clone())
            .or_insert_with(|| InterfaceNetworkInfo {
                ifindex: resolve_ifindex_by_name(&dev),
                ifname: dev,
                ssid: None,
                gateway_mac: None,
                is_default_route: true,
            });
        entry.is_default_route = true;
        if entry
            .gateway_mac
            .is_none()
        {
            entry.gateway_mac = gw_mac;
        }
    }

    NetworkSnapshot {
        interfaces: by_iface
            .into_values()
            .collect(),
        ..NetworkSnapshot::default()
    }
    .finalize()
}

/// Resolves numeric Linux interface index for `ifname`, returning `0` on failure.
fn resolve_ifindex_by_name(ifname: &str) -> u32
{
    let Ok(cn) = CString::new(ifname)
    else
    {
        return 0;
    };
    // SAFETY: `cn` is a NUL-terminated ASCII/UTF-8 interface name string.
    unsafe { libc::if_nametoindex(cn.as_ptr()) }
}
