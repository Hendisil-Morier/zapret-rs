//! ICMP error relation tracking and raw non-TCP/UDP/ICMP packet desync processors.

/// Shared interior-mutable reference wrappers for inherited conntrack entries.
use std::cell::RefCell;
/// Reference-counted ownership handle matching conntrack table entry storage.
use std::rc::Rc;

/// Protocol and payload tags passed to profile matchers and `DesyncTableInput`.
use crate::config::{L7Payload, L7Proto, ProfileMatchInput};
/// Connection tracking entry carried over onto ICMP error flows.
use crate::conntrack::CtrackEntry;
/// Core desync engine dispatching profile actions on ICMP and raw IP packets.
use crate::desync::engine::DesyncEngine;
/// Play-state holder initialized from inherited flow or stateless packet endpoints.
use crate::desync::play::{PlayState, ReplayContext, profile_slot_by_id};
/// Full `dp_match` selector supporting dual-IP ipsets and hostlist/autohostlist rules.
use crate::desync::profile_state::{FullMatchInput, find_matching_profile};
/// Endpoint IP extractor and ICMP-attached inner IP error classifier.
use crate::desync::verdict::{extract_endpoint_ip, is_icmp_error_with_attached_ip};
/// Intercepted packet metadata and kernel verdict decision variants.
use crate::intercepter::{Decision, QueuedPacket};
/// Borrowed zero-copy packet dissector used for ICMP and inner attached error payloads.
use crate::packet::{DissectedPacketView, dissect_packet_view};

/// Resolves cached `(hostname, is_ip)` from dst or src endpoint in `ipcache` when flow host is absent.
fn lookup_dual_ipcache_host(engine: &DesyncEngine, dis: &DissectedPacketView<'_>) -> Option<(String, bool)>
{
    let cache = engine
        .ipcache
        .borrow();
    if let Some(dst_ip) = extract_endpoint_ip(dis, false)
        && let Some((host, is_ip)) = cache.get_hostname(dst_ip)
    {
        return Some((host.to_owned(), is_ip));
    }
    if let Some(src_ip) = extract_endpoint_ip(dis, true)
        && let Some((host, is_ip)) = cache.get_hostname(src_ip)
    {
        return Some((host.to_owned(), is_ip));
    }
    None
}

/// Checks autohostlist membership for non-TCP/UDP paths (`dpi_desync_icmp_packet` / `ip_packet`).
fn autohostlist_allows(
    engine: &DesyncEngine,
    profile_idx: usize,
    hostname: Option<&str>,
    hostname_is_ip: bool,
    ctrack_check: Option<(bool, bool)>,
) -> bool
{
    let Some(host) = hostname
    else
    {
        return true;
    };
    if engine.profile_runtimes[profile_idx]
        .autolist
        .is_none()
    {
        return true;
    }
    if let Some((done, result)) = ctrack_check
        && done
    {
        return result;
    }
    engine.profile_runtimes[profile_idx]
        .hostlists
        .check(host, hostname_is_ip, false)
        .matched
}

/// Inherited parent-flow metadata recovered from an attached ICMP error payload.
struct InheritedIcmpFlow
{
    /// Matched L7 payload tag (`Ipv4`/`Ipv6` when attached inner IP parsed cleanly, else `Icmp`).
    l7payload: L7Payload,
    /// Shared parent conntrack entry, if present.
    ctrack: Option<Rc<RefCell<CtrackEntry>>>,
    /// Logical flow reverse direction relative to the tracked flow.
    b_reverse: bool,
    /// Inherited profile ID from the parent flow.
    prof_id: Option<u32>,
    /// Inherited L7 protocol from the parent flow.
    l7proto: L7Proto,
    /// Inherited hostname and IP literal marker.
    host: Option<String>,
    host_is_ip: bool,
    /// Cached autohostlist lookup result `(done, matched)`.
    ctrack_check: Option<(bool, bool)>,
}

/// Resolves parent-flow metadata for an ICMP error message, falling back to interface direction.
fn resolve_icmp_flow(
    engine: &DesyncEngine,
    pkt: &QueuedPacket<'_>,
    dis: &DissectedPacketView<'_>,
    icmp_type: u8,
) -> InheritedIcmpFlow
{
    let mut out = InheritedIcmpFlow {
        l7payload: L7Payload::Icmp,
        ctrack: None,
        b_reverse: pkt
            .ifin
            .is_some_and(|s| !s.is_empty())
            && !pkt
                .ifout
                .is_some_and(|s| !s.is_empty()),
        prof_id: None,
        l7proto: L7Proto::Unknown,
        host: None,
        host_is_ip: false,
        ctrack_check: None,
    };
    if is_icmp_error_with_attached_ip(dis, icmp_type)
        && !dis
            .payload
            .is_empty()
    {
        let inner = dissect_packet_view(dis.payload, true);
        if inner
            .ip
            .is_some()
            || inner
                .ip6
                .is_some()
        {
            out.l7payload = if inner
                .ip
                .is_some()
            {
                L7Payload::Ipv4
            }
            else
            {
                L7Payload::Ipv6
            };
            if let Some((entry_rc, rev)) = engine
                .runtime()
                .conntrack()
                .borrow()
                .double_search_view(&inner)
            {
                out.b_reverse = !rev;
                let entry = entry_rc.borrow();
                out.prof_id = entry.profile_index;
                out.l7proto = entry.l7proto;
                out.host = entry
                    .hostname
                    .clone();
                out.host_is_ip = entry.hostname_is_ip;
                out.ctrack_check = Some((entry.check_done, entry.check_result));
                drop(entry);
                out.ctrack = Some(entry_rc);
            }
        }
    }
    out
}

/// Normalized dispatch parameters shared between `process_icmp_packet` and `process_raw_ip_packet`.
struct NonL4Dispatch<'a>
{
    /// Resolved profile index in `engine.profiles`.
    profile_idx: usize,
    /// Inherited parent conntrack flow handle (only for ICMP errors).
    ctrack: Option<Rc<RefCell<CtrackEntry>>>,
    /// Raw direction mismatch flag (`ifin` present without `ifout`).
    b_reverse: bool,
    /// Effective incoming flag passed into `PlayState`.
    incoming: bool,
    /// Source IP address if extracted cleanly.
    src_ip: Option<std::net::IpAddr>,
    /// Destination IP address extracted from IPv4/IPv6 header.
    dst_ip: std::net::IpAddr,
    /// L7 protocol tag passed into `PlayState`.
    l7proto: L7Proto,
    /// L7 payload classification tag passed into `PlayState`.
    l7payload: L7Payload,
    /// Active L3/L4 borrowed view.
    dis: &'a DissectedPacketView<'a>,
}

/// Builds a non-TCP/UDP `PlayState` from `info` and dispatches into profile execution.
fn dispatch_non_l4_play(engine: &DesyncEngine, pkt: &QueuedPacket<'_>, info: NonL4Dispatch<'_>) -> Decision
{
    let target_ip4 = info
        .dis
        .ip
        .map(|ip| if info.incoming { ip.src } else { ip.dst });
    let target_ip6 = info
        .dis
        .ip6
        .map(|ip6| if info.incoming { ip6.src } else { ip6.dst });
    let ps = PlayState {
        profile_idx: Some(info.profile_idx),
        ctrack: info
            .ctrack
            .clone(),
        ctrack_replay: info.ctrack,
        b_reverse: info.b_reverse,
        incoming: info.incoming,
        target_ip: if info.incoming
        {
            info.src_ip
                .unwrap_or(info.dst_ip)
        }
        else
        {
            info.dst_ip
        },
        target_ip4,
        target_ip6,
        target_port: 0,
        client_label: String::new(),
        l7proto: info.l7proto,
        l7payload: info.l7payload,
        host: None,
        fwmark: pkt.mark,
    };
    engine.dispatch_state(&ReplayContext::live(), pkt, info.dis, &ps, None, None)
}

/// Processes an ICMPv4 or ICMPv6 packet, inheriting parent flow state on RELATED error messages.
pub(crate) fn process_icmp_packet(
    engine: &DesyncEngine,
    pkt: &QueuedPacket<'_>,
    dis: &DissectedPacketView<'_>,
) -> Decision
{
    let (Some(icmp), Some(dst_ip)) = (dis.icmp, extract_endpoint_ip(dis, false))
    else
    {
        return Decision::Pass;
    };

    let mut flow = resolve_icmp_flow(engine, pkt, dis, icmp.icmp_type);
    let incoming = if flow
        .ctrack
        .is_some()
    {
        flow.b_reverse ^ engine.server
    }
    else
    {
        flow.b_reverse
    };
    if flow
        .host
        .is_none()
        && let Some((cached, is_ip)) = lookup_dual_ipcache_host(engine, dis)
    {
        flow.host = Some(cached);
        flow.host_is_ip = is_ip;
    }

    let src_ip = extract_endpoint_ip(dis, true);

    let profile_idx = match flow
        .prof_id
        .and_then(|id| profile_slot_by_id(&engine.profiles, id))
    {
        Some(idx) => Some(idx),
        None =>
        {
            let match_input = FullMatchInput {
                base: ProfileMatchInput {
                    is_v6: dis
                        .ip6
                        .is_some(),
                    l4proto: dis.l4proto,
                    port: 0,
                    icmp_type: icmp.icmp_type,
                    icmp_code: icmp.icmp_code,
                    fwmark: pkt.mark,
                    l7proto: L7Proto::Unknown,
                },
                primary_ip: dst_ip,
                reverse_ip: src_ip,
                hostname: flow
                    .host
                    .as_deref(),
                hostname_is_ip: flow.host_is_ip,
            };
            let found = find_matching_profile(&engine.profiles, &engine.profile_runtimes, &match_input);
            if let (Some(idx), Some(rc)) = (found, &flow.ctrack)
            {
                let mut e = rc.borrow_mut();
                e.profile_searched = true;
                e.profile_index = Some(engine.profiles[idx].index);
            }
            found
        }
    };

    let Some(idx) = profile_idx
    else
    {
        return Decision::Pass;
    };
    if !autohostlist_allows(
        engine,
        idx,
        flow.host
            .as_deref(),
        flow.host_is_ip,
        flow.ctrack_check,
    )
    {
        return Decision::Pass;
    }

    dispatch_non_l4_play(
        engine,
        pkt,
        NonL4Dispatch {
            profile_idx: idx,
            ctrack: flow.ctrack,
            b_reverse: flow.b_reverse,
            incoming,
            src_ip,
            dst_ip,
            l7proto: flow.l7proto,
            l7payload: flow.l7payload,
            dis,
        },
    )
}

/// Processes non-TCP/UDP/ICMP raw IP packets without conntrack (`dpi_desync_ip_packet`).
pub(crate) fn process_raw_ip_packet(
    engine: &DesyncEngine,
    pkt: &QueuedPacket<'_>,
    dis: &DissectedPacketView<'_>,
) -> Decision
{
    let Some(dst_ip) = extract_endpoint_ip(dis, false)
    else
    {
        return Decision::Pass;
    };
    let src_ip = extract_endpoint_ip(dis, true);
    let (host, host_is_ip) = match lookup_dual_ipcache_host(engine, dis)
    {
        Some((h, is_ip)) => (Some(h), is_ip),
        None => (None, false),
    };

    let match_input = FullMatchInput {
        base: ProfileMatchInput {
            is_v6: dis
                .ip6
                .is_some(),
            l4proto: dis.l4proto,
            port: 0,
            icmp_type: 0xFF,
            icmp_code: 0xFF,
            fwmark: pkt.mark,
            l7proto: L7Proto::Unknown,
        },
        primary_ip: dst_ip,
        reverse_ip: src_ip,
        hostname: host.as_deref(),
        hostname_is_ip: host_is_ip,
    };
    let Some(idx) = find_matching_profile(&engine.profiles, &engine.profile_runtimes, &match_input)
    else
    {
        return Decision::Pass;
    };
    if !autohostlist_allows(engine, idx, host.as_deref(), host_is_ip, None)
    {
        return Decision::Pass;
    }

    let b_reverse = pkt
        .ifin
        .is_some_and(|s| !s.is_empty())
        && !pkt
            .ifout
            .is_some_and(|s| !s.is_empty());
    dispatch_non_l4_play(
        engine,
        pkt,
        NonL4Dispatch {
            profile_idx: idx,
            ctrack: None,
            b_reverse,
            incoming: b_reverse,
            src_ip,
            dst_ip,
            l7proto: L7Proto::Unknown,
            l7payload: L7Payload::Unknown,
            dis,
        },
    )
}
