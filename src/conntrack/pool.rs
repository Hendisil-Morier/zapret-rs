//! Bidirectional TCP/UDP connection tracking table, state transitions, and timeout purging.

/// Single-threaded interior mutability for mutable per-flow state shared with `DesyncContextState`.
use std::cell::RefCell;
/// Hash map and second-chance clock ring storing active connections keyed by 5-tuple.
use std::collections::{HashMap, VecDeque};
/// Single-thread reference counting for passing tracked flow handles across actions and Lua `ctx`.
use std::rc::Rc;

/// Embedded Lua state reference passed when initializing per-flow `lua_state` tables.
use mlua::Lua;

/// Per-flow tracking record and TCP handshake helpers.
use crate::conntrack::entry::{CtrackEntry, is_tcp_syn, is_tcp_synack};
/// Per-packet state transition and TCP sequence/window update helpers.
use crate::conntrack::feed::{PacketFeedMeta, SynOptions, TcpFeedMeta, feed_packet};
/// Shared global reassembly/delayed byte budget tracked across pool flows.
use crate::conntrack::reasm::{DEFAULT_GLOBAL_REASM_BUDGET_BYTES, GlobalBufferBudget};
/// Connection tuple key, handshake state, capacity cap, and configurable timeout thresholds.
use crate::conntrack::types::{ConnKey, ConnState, ConntrackTimeouts, DEFAULT_CTRACK_MAX_ENTRIES};
/// Protocol identifiers (`IPPROTO_TCP`/`UDP`) used for timeout classification sweeps.
use crate::packet::constants::{IPPROTO_TCP, IPPROTO_UDP};
/// Parsed packet and zero-copy view structs consumed on every tracked packet arrival.
use crate::packet::{DissectedPacket, DissectedPacketView};
/// Monotonic boottime `timespec` recorded on flow creation, packet update, and purge scans.
use crate::timer::MonotonicTime;

/// Hash-indexed connection tracking pool with configurable state timeouts (`t_conntrack`).
pub struct ConntrackPool
{
    /// Inactivity timeouts and minimum seconds between cleanup passes.
    timeouts: ConntrackTimeouts,
    /// Maximum tracked flows retained concurrently (`0` disables capacity clamping).
    max_entries: usize,
    /// Monotonic second timestamp of the previous eviction sweep (`t_last_purge`).
    last_purge_sec: i64,
    /// Shared memory budget bounding total reassembly and delayed packet bytes across flows.
    budget: GlobalBufferBudget,
    /// Active connections keyed by normalized client-to-server 5-tuple [`ConnKey`].
    entries: HashMap<ConnKey, Rc<RefCell<CtrackEntry>>>,
    /// Second-chance clock queue bounding capacity eviction to $O(1)$ amortized per insert.
    clock: VecDeque<ConnKey>,
}

impl Default for ConntrackPool
{
    /// Returns an empty conntrack pool with default timeouts and [`DEFAULT_CTRACK_MAX_ENTRIES`] cap.
    fn default() -> Self
    {
        Self::new(ConntrackTimeouts::default())
    }
}

impl ConntrackPool
{
    /// Creates an empty conntrack pool governed by `timeouts` and [`DEFAULT_CTRACK_MAX_ENTRIES`].
    pub fn new(timeouts: ConntrackTimeouts) -> Self
    {
        Self {
            timeouts,
            max_entries: DEFAULT_CTRACK_MAX_ENTRIES,
            last_purge_sec: 0,
            budget: GlobalBufferBudget::new(DEFAULT_GLOBAL_REASM_BUDGET_BYTES),
            entries: HashMap::new(),
            clock: VecDeque::new(),
        }
    }

    /// Returns the total currently buffered bytes across active reassembly and delayed queues.
    pub fn queued_bytes(&self) -> usize
    {
        self.budget
            .used_bytes()
    }

    /// Returns the configured global byte cap across all concurrent flows (`0` = unbounded).
    pub fn max_buffer_bytes(&self) -> usize
    {
        self.budget
            .max_bytes()
    }

    /// Configures the global byte ceiling across active reassembly and delayed buffers.
    pub fn set_max_buffer_bytes(&mut self, max_bytes: usize)
    {
        self.budget
            .set_max_bytes(max_bytes);
    }

    /// Returns the configured maximum active flow capacity (`0` = unbounded).
    pub const fn max_entries(&self) -> usize
    {
        self.max_entries
    }

    /// Configures the maximum concurrent tracked flow limit (`0` = unbounded).
    pub fn set_max_entries(&mut self, max_entries: usize)
    {
        self.max_entries = max_entries;
    }

    /// Ensures room exists for a new flow, purging expired entries then evicting oldest idle flows.
    fn ensure_insert_capacity(&mut self, lua: Option<&Lua>, now_sec: i64) -> bool
    {
        if self.max_entries == 0
            || self
                .entries
                .len()
                < self.max_entries
        {
            return true;
        }
        let before = self
            .entries
            .len();
        if self.last_purge_sec != now_sec
        {
            self.last_purge_sec = now_sec;
            self.purge_now(now_sec);
        }
        evict_clock_to_capacity(&mut self.entries, &mut self.clock, self.max_entries, |rc| {
            match rc.try_borrow_mut()
            {
                Ok(mut entry) if entry.evict_recent =>
                {
                    entry.evict_recent = false;
                    true
                }
                Ok(_) => false,
                Err(_) => true,
            }
        });
        if self
            .entries
            .len()
            < before
            && let Some(l) = lua
        {
            l.expire_registry_values();
        }
        self.entries
            .len()
            < self.max_entries
    }

    /// Returns the number of currently tracked connections.
    pub fn len(&self) -> usize
    {
        self.entries
            .len()
    }

    /// Returns `true` when no connections are tracked.
    pub fn is_empty(&self) -> bool
    {
        self.entries
            .is_empty()
    }

    /// Removes all tracked connections immediately (releasing Lua registry keys cleanly before drop).
    pub fn clear(&mut self)
    {
        self.entries
            .clear();
        self.clock
            .clear();
    }

    /// Clears cached unmatched-profile flags across live flows so updated lists (`SIGHUP`) re-evaluate.
    pub fn reset_unmatched_profiles(&mut self)
    {
        for entry_rc in self
            .entries
            .values()
        {
            let mut entry = entry_rc.borrow_mut();
            if entry
                .profile_index
                .is_none()
            {
                entry.profile_searched = false;
            }
        }
    }

    /// Returns the currently configured timeouts and purge cadence.
    pub const fn timeouts(&self) -> ConntrackTimeouts
    {
        self.timeouts
    }

    /// Updates timeout thresholds and purge cadence.
    pub const fn set_timeouts(&mut self, timeouts: ConntrackTimeouts)
    {
        self.timeouts = timeouts;
    }

    /// Looks up an existing flow in forward then reverse orientation using `key`.
    fn search_by_key(&self, key: ConnKey) -> Option<(Rc<RefCell<CtrackEntry>>, bool)>
    {
        if let Some(entry) = self
            .entries
            .get(&key)
        {
            return Some((Rc::clone(entry), false));
        }
        let rev = key.swapped();
        self.entries
            .get(&rev)
            .map(|entry| (Rc::clone(entry), true))
    }

    /// Looks up an existing flow in forward then reverse orientation without modifying state.
    pub fn double_search(&self, dis: &DissectedPacket) -> Option<(Rc<RefCell<CtrackEntry>>, bool)>
    {
        self.search_by_key(ConnKey::extract(dis, false)?)
    }

    /// Zero-copy counterpart to [`Self::double_search`] for borrowed [`DissectedPacketView`].
    pub fn double_search_view(
        &self,
        view: &DissectedPacketView<'_>,
    ) -> Option<(Rc<RefCell<CtrackEntry>>, bool)>
    {
        self.search_by_key(ConnKey::extract_view(view, false)?)
    }

    /// Drops the matching flow entry from either direction if present (`ConntrackPoolDrop`).
    pub fn drop_conn(&mut self, dis: &DissectedPacket) -> bool
    {
        let Some(key) = ConnKey::extract(dis, false)
        else
        {
            return false;
        };
        if self
            .entries
            .remove(&key)
            .is_some()
        {
            return true;
        }
        self.entries
            .remove(&key.swapped())
            .is_some()
    }

    /// Scans all entries and removes any expired or `cutoff`-marked connections, returning count evicted.
    pub fn purge_now(&mut self, now_sec: i64) -> usize
    {
        let before = self
            .entries
            .len();
        let t = self.timeouts;
        self.entries
            .retain(|conn, entry_rc| {
                let Ok(entry) = entry_rc.try_borrow()
                else
                {
                    return true;
                };
                if entry.cutoff
                {
                    return false;
                }
                let idle = now_sec.saturating_sub(
                    entry
                        .pos
                        .t_last
                        .sec,
                );
                let limit = match conn.l4proto
                {
                    IPPROTO_TCP => match entry.pos.state
                    {
                        ConnState::Syn => i64::from(t.syn),
                        ConnState::Established => i64::from(t.established),
                        ConnState::Fin => i64::from(t.fin),
                    },
                    IPPROTO_UDP => i64::from(t.udp),
                    _ => return false,
                };
                idle < limit
            });
        self.clock
            .retain(|k| {
                self.entries
                    .contains_key(k)
            });
        before.saturating_sub(
            self.entries
                .len(),
        )
    }

    /// Purges expired entries at most once per [`ConntrackTimeouts::purge_interval`] seconds.
    pub fn purge_rate_limited(&mut self, now_sec: i64) -> usize
    {
        if now_sec.saturating_sub(self.last_purge_sec)
            < self
                .timeouts
                .purge_interval
        {
            return 0;
        }
        self.last_purge_sec = now_sec;
        self.purge_now(now_sec)
    }

    /// Feeds one packet into conntrack, creating new entries on TCP `SYN`, `SYN-ACK`, or UDP.
    ///
    /// Returns `Ok(None)` for non-TCP/UDP packets and mid-stream TCP packets lacking prior state.
    pub fn feed(
        &mut self,
        lua: Option<&Lua>,
        dis: &DissectedPacket,
        now: MonotonicTime,
    ) -> mlua::Result<Option<(Rc<RefCell<CtrackEntry>>, bool)>>
    {
        let fwd_key = ConnKey::extract(dis, false);
        let meta = PacketFeedMeta {
            l4proto: dis.l4proto,
            ip6_flow: dis
                .ip6
                .as_ref()
                .map_or(0, |ip6| ip6.flow),
            tcp: dis
                .tcp
                .as_ref()
                .map(|t| TcpFeedMeta {
                    seq: t.seq,
                    ack: t.ack,
                    flags: t.flags,
                    window: t.window,
                    syn_opts: SynOptions::Parsed(&t.options),
                }),
            is_udp: dis
                .udp
                .is_some(),
            payload_len: dis
                .payload
                .as_ref()
                .map_or(0usize, Vec::len),
        };
        let Some(key) = fwd_key
        else
        {
            return Ok(None);
        };
        self.feed_meta(lua, key, meta, now)
    }

    /// Zero-copy counterpart to [`Self::feed`] accepting a borrowed [`DissectedPacketView`].
    pub fn feed_view(
        &mut self,
        lua: Option<&Lua>,
        view: &DissectedPacketView<'_>,
        now: MonotonicTime,
    ) -> mlua::Result<Option<(Rc<RefCell<CtrackEntry>>, bool)>>
    {
        let Some(fwd_key) = ConnKey::extract_view(view, false)
        else
        {
            return Ok(None);
        };
        let meta = PacketFeedMeta {
            l4proto: view.l4proto,
            ip6_flow: view
                .ip6
                .map_or(0, |ip6| ip6.flow),
            tcp: view
                .tcp
                .map(|t| TcpFeedMeta {
                    seq: t.seq,
                    ack: t.ack,
                    flags: t.flags,
                    window: t.window,
                    syn_opts: SynOptions::Raw(t.options_raw),
                }),
            is_udp: view
                .udp
                .is_some(),
            payload_len: view
                .payload
                .len(),
        };
        self.feed_meta(lua, fwd_key, meta, now)
    }

    /// Allocates and registers a new tracked entry in `entries` + `clock` when capacity permits.
    fn insert_entry(
        &mut self,
        lua: Option<&Lua>,
        key: ConnKey,
        now_sec: i64,
    ) -> mlua::Result<Option<Rc<RefCell<CtrackEntry>>>>
    {
        if !self.ensure_insert_capacity(lua, now_sec)
        {
            return Ok(None);
        }
        let created = Rc::new(RefCell::new(CtrackEntry::with_budget(
            lua,
            self.budget
                .clone(),
        )?));
        self.entries
            .insert(key, Rc::clone(&created));
        self.clock
            .push_back(key);
        Ok(Some(created))
    }

    /// Shared core conntrack lookup/insertion/update implementation driven by normalized `meta`.
    fn feed_meta(
        &mut self,
        lua: Option<&Lua>,
        fwd_key: ConnKey,
        meta: PacketFeedMeta<'_>,
        now: MonotonicTime,
    ) -> mlua::Result<Option<(Rc<RefCell<CtrackEntry>>, bool)>>
    {
        let (entry_rc, b_reverse, was_hit) = if let Some(hit) = self
            .entries
            .get(&fwd_key)
        {
            (Rc::clone(hit), false, true)
        }
        else
        {
            let rev_key = fwd_key.swapped();
            if let Some(hit) = self
                .entries
                .get(&rev_key)
            {
                (Rc::clone(hit), true, true)
            }
            else if let Some(tcp) = meta.tcp
                && (is_tcp_syn(tcp.flags) || is_tcp_synack(tcp.flags))
            {
                let is_synack = !is_tcp_syn(tcp.flags);
                let key = if is_synack { rev_key } else { fwd_key };
                let Some(created) = self.insert_entry(lua, key, now.sec)?
                else
                {
                    return Ok(None);
                };
                (created, is_synack, false)
            }
            else if meta.is_udp
            {
                let Some(created) = self.insert_entry(lua, fwd_key, now.sec)?
                else
                {
                    return Ok(None);
                };
                (created, false, false)
            }
            else
            {
                return Ok(None);
            }
        };

        {
            let mut entry = entry_rc.borrow_mut();
            feed_packet(&mut entry, lua, b_reverse, meta, now)?;
            if was_hit
            {
                entry.evict_recent = true;
            }
        }
        Ok(Some((entry_rc, b_reverse)))
    }
}

/// Bounded second-chance clock eviction sweeping `clock` until `entries.len() < max_entries`.
///
/// Calls `keep_recent` for each candidate currently in `entries`; returning `true` rotates the
/// key to the back of `clock` (second chance), while `false` evicts it.
pub fn evict_clock_to_capacity<K, V, S, F>(
    entries: &mut HashMap<K, V, S>,
    clock: &mut VecDeque<K>,
    max_entries: usize,
    mut keep_recent: F,
) where
    K: Eq + std::hash::Hash + Clone,
    S: std::hash::BuildHasher,
    F: FnMut(&mut V) -> bool,
{
    let mut rotation_budget = clock
        .len()
        .saturating_mul(2)
        .saturating_add(1);
    while entries.len() >= max_entries && rotation_budget > 0
    {
        rotation_budget -= 1;
        let Some(cand) = clock.pop_front()
        else
        {
            break;
        };
        let keep = match entries.get_mut(&cand)
        {
            None => continue,
            Some(val) => keep_recent(val),
        };
        if keep
        {
            clock.push_back(cand);
        }
        else
        {
            entries.remove(&cand);
        }
    }
}
