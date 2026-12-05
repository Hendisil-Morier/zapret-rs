//! Rate-limited, TTL-expiring `(ip, iface)` cache for DNS hostnames and incoming TTLs.

use std::collections::hash_map::Entry;
/// Hash map and second-chance clock ring storing per-endpoint cached hostnames and hop limits.
use std::collections::{HashMap, VecDeque};
/// Fast slice hashing and equality for stack-inlined interface names.
use std::hash::{Hash, Hasher};
/// Unified IPv4/IPv6 key component (`ip4if` / `ip6if` in `pools.h`).
use std::net::IpAddr;

/// Inline interface-name buffer capacity matching Linux `IFNAMSIZ` (`16` bytes).
const INLINE_IFACE_CAP: usize = 16;

/// Interface name map key stored inline on the stack up to `16` bytes, avoiding per-packet heap allocations.
#[derive(Debug, Clone)]
enum IfaceKey
{
    /// Stack-resident interface name (`0..=16` bytes, covering all real Linux interfaces and `""`).
    Inline
    {
        /// Valid prefix length inside `buf`.
        len: u8,
        /// Zero-padded byte array storing the interface name.
        buf: [u8; INLINE_IFACE_CAP],
    },
    /// Heap-allocated fallback for synthetic interface names longer than `16` bytes.
    Heap(Box<str>),
}

impl IfaceKey
{
    /// Builds an [`IfaceKey`] without allocating whenever `iface.len() <= 16`.
    fn new(iface: &str) -> Self
    {
        let bytes = iface.as_bytes();
        if bytes.len() <= INLINE_IFACE_CAP
        {
            let mut buf = [0u8; INLINE_IFACE_CAP];
            buf[..bytes.len()].copy_from_slice(bytes);
            Self::Inline { len: bytes.len() as u8, buf }
        }
        else
        {
            Self::Heap(iface.into())
        }
    }

    /// Returns the stored interface name bytes.
    fn as_bytes(&self) -> &[u8]
    {
        match self
        {
            Self::Inline { len, buf } => &buf[..usize::from(*len)],
            Self::Heap(s) => s.as_bytes(),
        }
    }
}

impl PartialEq for IfaceKey
{
    fn eq(&self, other: &Self) -> bool
    {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for IfaceKey {}

impl Hash for IfaceKey
{
    fn hash<H: Hasher>(&self, state: &mut H)
    {
        self.as_bytes()
            .hash(state);
    }
}

/// Default IPCache entry lifetime in seconds (`DEFAULT_IPCACHE_LIFETIME` = `7200`).
pub const DEFAULT_IPCACHE_LIFETIME_SEC: i64 = 7200;
/// Default maximum cached `(ip, iface)` entries retained concurrently (`0` disables cap).
pub const DEFAULT_IPCACHE_MAX_ENTRIES: usize = 65_536;

/// Cached metadata associated with one remote IP (and interface for TTL entries) (`ip_cache_item`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCacheEntry
{
    /// Monotonic boottime timestamp in seconds of the most recent access (`last`).
    pub last_sec: i64,
    /// Optional learned hostname associated with this IP (populated via DNS responses).
    pub hostname: Option<String>,
    /// `true` when `hostname` represents a literal IP address string.
    pub hostname_is_ip: bool,
    /// Cached incoming IPv4 TTL or IPv6 Hop Limit (`0` when unset).
    pub ttl: u8,
}

/// Internal cache slot wrapping [`IpCacheEntry`] with a second-chance eviction reference bit.
#[derive(Debug, Clone)]
struct IpCacheSlot
{
    /// Public cached metadata for `(addr, iface)`.
    data: IpCacheEntry,
    /// Cleared on clock sweep; set on cache hit without touching the clock queue.
    recent: bool,
}

/// Time-expiring dual-stack IP cache keyed by `(IpAddr, iface)` (`ip_cache`).
#[derive(Debug)]
pub struct IpCache
{
    /// Stored entries keyed by remote IP address and interface name (`""` for global hostname keys).
    entries: HashMap<(IpAddr, IfaceKey), IpCacheSlot>,
    /// Second-chance clock queue bounding eviction work to $O(1)$ amortized per insert.
    clock: VecDeque<(IpAddr, IfaceKey)>,
    /// Entry expiration lifetime in seconds (`0` disables expiration).
    lifetime_sec: i64,
    /// Maximum cached `(ip, iface)` entries retained concurrently (`0` disables cap).
    max_entries: usize,
    /// Whether DNS-derived hostname caching is enabled (`params.cache_hostname`).
    cache_hostname: bool,
    /// Boottime second of the last executed purge sweep (`ipcache_purge_prev`).
    last_purge_sec: i64,
}

impl Default for IpCache
{
    fn default() -> Self
    {
        Self::new(DEFAULT_IPCACHE_LIFETIME_SEC, false)
    }
}

impl IpCache
{
    /// Creates an [`IpCache`] configured with `lifetime_sec` (`0` = never expire) and `cache_hostname`.
    pub fn new(lifetime_sec: i64, cache_hostname: bool) -> Self
    {
        Self {
            entries: HashMap::new(),
            clock: VecDeque::new(),
            lifetime_sec: lifetime_sec.max(0),
            max_entries: DEFAULT_IPCACHE_MAX_ENTRIES,
            cache_hostname,
            last_purge_sec: i64::MIN,
        }
    }

    /// Returns the configured maximum cached entry capacity (`0` = unbounded).
    pub const fn max_entries(&self) -> usize
    {
        self.max_entries
    }

    /// Configures the maximum cached `(ip, iface)` entry limit (`0` = unbounded).
    pub fn set_max_entries(&mut self, max_entries: usize)
    {
        self.max_entries = max_entries;
    }

    /// Returns the configured expiration lifetime in seconds (`0` disables expiry).
    pub fn lifetime_sec(&self) -> i64
    {
        self.lifetime_sec
    }

    /// Returns whether hostname caching (`--ipcache-hostname`) is enabled.
    pub fn cache_hostname(&self) -> bool
    {
        self.cache_hostname
    }

    /// Returns the number of active cached `(ip, iface)` entries.
    pub fn len(&self) -> usize
    {
        self.entries
            .len()
    }

    /// Returns `true` when the cache contains no entries.
    pub fn is_empty(&self) -> bool
    {
        self.entries
            .is_empty()
    }

    /// Removes all entries from the cache (`ipcacheDestroy`).
    pub fn clear(&mut self)
    {
        self.entries
            .clear();
        self.clock
            .clear();
    }

    /// Looks up an entry by `(addr, iface)` without refreshing its timestamp (`ipcacheFind`).
    pub fn find(&self, addr: IpAddr, iface: &str) -> Option<&IpCacheEntry>
    {
        self.entries
            .get(&(addr, IfaceKey::new(iface)))
            .map(|slot| &slot.data)
    }

    /// Evicts entries via second-chance clock sweep until below `max_entries`.
    fn evict_clock_to_capacity(&mut self)
    {
        while self
            .entries
            .len()
            >= self.max_entries
        {
            let Some(cand) = self
                .clock
                .pop_front()
            else
            {
                break;
            };
            let Some(slot) = self
                .entries
                .get_mut(&cand)
            else
            {
                continue;
            };
            if slot.recent
            {
                slot.recent = false;
                self.clock
                    .push_back(cand);
            }
            else
            {
                self.entries
                    .remove(&cand);
            }
        }
    }

    /// Inserts or refreshes `(addr, iface)`, purging expired items and evicting via clock sweep if full.
    fn touch_inner(&mut self, addr: IpAddr, iface: &str, now_sec: i64) -> &mut IpCacheEntry
    {
        let key = (addr, IfaceKey::new(iface));
        if self.max_entries > 0
            && self
                .entries
                .len()
                >= self.max_entries
            && !self
                .entries
                .contains_key(&key)
        {
            self.purge_rate_limited(now_sec);
            self.evict_clock_to_capacity();
        }
        match self
            .entries
            .entry(key)
        {
            Entry::Occupied(occ) =>
            {
                let slot = occ.into_mut();
                slot.data
                    .last_sec = now_sec;
                if !slot.recent
                {
                    slot.recent = true;
                }
                &mut slot.data
            }
            Entry::Vacant(vac) =>
            {
                self.clock
                    .push_back(
                        vac.key()
                            .clone(),
                    );
                &mut vac
                    .insert(IpCacheSlot {
                        data: IpCacheEntry {
                            last_sec: now_sec,
                            hostname: None,
                            hostname_is_ip: false,
                            ttl: 0,
                        },
                        recent: false,
                    })
                    .data
            }
        }
    }

    /// Refreshes or inserts an entry for `(addr, iface)`, evicting the oldest entry if at capacity.
    pub fn try_touch(&mut self, addr: IpAddr, iface: &str, now_sec: i64) -> Option<&mut IpCacheEntry>
    {
        Some(self.touch_inner(addr, iface, now_sec))
    }

    /// Returns the entry for `(addr, iface)` after inserting/refreshing `last_sec` (`ipcacheTouch`).
    ///
    /// Evicts expired entries (or the oldest entry when full) to uphold `max_entries`.
    pub fn touch(&mut self, addr: IpAddr, iface: &str, now_sec: i64) -> &mut IpCacheEntry
    {
        self.touch_inner(addr, iface, now_sec)
    }

    /// Caches `hostname` under global key `(addr, "")` when `cache_hostname` is enabled (`ipcache_put_hostname`).
    pub fn put_hostname(&mut self, addr: IpAddr, hostname: &str, hostname_is_ip: bool, now_sec: i64)
    {
        if !self.cache_hostname
        {
            return;
        }
        let entry = self.touch(addr, "", now_sec);
        if entry
            .hostname
            .as_deref()
            != Some(hostname)
        {
            entry.hostname = Some(hostname.to_owned());
            entry.hostname_is_ip = hostname_is_ip;
        }
    }

    /// Retrieves a cached hostname for `addr` under global key `(addr, "")` (`ipcache_get_hostname`).
    pub fn get_hostname(&self, addr: IpAddr) -> Option<(&str, bool)>
    {
        if !self.cache_hostname
        {
            return None;
        }
        let entry = self.find(addr, "")?;
        entry
            .hostname
            .as_deref()
            .map(|h| (h, entry.hostname_is_ip))
    }

    /// Updates cached `(addr, iface)` TTL from `incoming_ttl`, or populates `incoming_ttl` from cache.
    ///
    /// Matches `ipcache_update_ttl` in `zapret2/nfq2/desync.c:780-810`: inactive in `server_mode`.
    pub fn update_ttl(
        &mut self,
        addr: IpAddr,
        iface: &str,
        incoming_ttl: &mut u8,
        server_mode: bool,
        now_sec: i64,
    )
    {
        if server_mode
        {
            return;
        }
        if *incoming_ttl != 0
        {
            if let Some(entry) = self.try_touch(addr, iface, now_sec)
            {
                entry.ttl = *incoming_ttl;
            }
        }
        else if let Some(cached) = self.get_ttl(addr, iface, server_mode)
        {
            *incoming_ttl = cached;
        }
    }

    /// Looks up a non-zero cached TTL for `(addr, iface)` in client mode (`ipcache_get_ttl`).
    pub fn get_ttl(&self, addr: IpAddr, iface: &str, server_mode: bool) -> Option<u8>
    {
        if server_mode
        {
            return None;
        }
        self.find(addr, iface)
            .map(|e| e.ttl)
            .filter(|&ttl| ttl != 0)
    }

    /// Evicts entries whose `last_sec + lifetime_sec <= now_sec` when `lifetime_sec > 0`.
    pub fn purge(&mut self, now_sec: i64)
    {
        if self.lifetime_sec == 0
        {
            return;
        }
        let lifetime = self.lifetime_sec;
        self.entries
            .retain(|_, slot| {
                now_sec
                    < slot
                        .data
                        .last_sec
                        .saturating_add(lifetime)
            });
        self.clock
            .retain(|k| {
                self.entries
                    .contains_key(k)
            });
    }

    /// Runs [`Self::purge`] at most once per monotonic boottime second (`ipcachePurgeRateLimited`).
    pub fn purge_rate_limited(&mut self, now_sec: i64)
    {
        if self.last_purge_sec != now_sec
        {
            self.purge(now_sec);
            self.last_purge_sec = now_sec;
        }
    }
}
