//! Scheduled timer pool managing registration, re-entrant callbacks, and monotonic deadlines.

/// Single-threaded reference counting and interior mutability for timer pool sharing.
use std::cell::RefCell;
/// Standard collections for ordered timer storage.
use std::collections::BTreeMap;
/// Reference counting for passing shared timer pool handles into Lua closures.
use std::rc::Rc;

/// Portable monotonic epoch fallback used on non-Linux targets.
#[cfg(not(target_os = "linux"))]
use std::sync::OnceLock;
/// Atomic boolean flag for cooperative shutdown signaling across `--intercept=0` loops.
use std::sync::atomic::{AtomicBool, Ordering};
/// Time duration and sleep primitives for waiting between timer deadlines.
use std::time::Duration;
/// Monotonic instant fallback used on non-Linux targets.
#[cfg(not(target_os = "linux"))]
use std::time::Instant;

/// Embedded Lua types for executing callbacks and retrieving registry keys.
use mlua::{Function, Lua, RegistryKey, Value};

/// Maximum duration in milliseconds to sleep in a single slice before re-checking `stop`.
const MAX_SLEEP_SLICE_MS: u64 = 50;

/// Nanosecond-precision monotonic timestamp matching Linux `struct timespec`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MonotonicTime
{
    /// Whole seconds since monotonic clock epoch.
    pub sec: i64,
    /// Nanoseconds within the current second (`0..1_000_000_000`).
    pub nsec: i64,
}

impl MonotonicTime
{
    /// Converts this monotonic timestamp into floating-point seconds (`tv_sec + tv_nsec / 1e9`).
    pub fn as_secs_f64(self) -> f64
    {
        (self.sec as f64) + (self.nsec as f64) / 1_000_000_000.0
    }

    /// Computes elapsed seconds from `start` to `self` in floating-point seconds.
    pub fn elapsed_secs_f64(self, start: MonotonicTime) -> f64
    {
        ((self.sec - start.sec) as f64) + ((self.nsec - start.nsec) as f64) / 1_000_000_000.0
    }

    /// Converts this monotonic timestamp into whole milliseconds since the clock epoch.
    pub fn as_millis(self) -> u64
    {
        let secs = u64::try_from(self.sec).unwrap_or(0);
        let nsecs = u64::try_from(self.nsec).unwrap_or(0);
        secs.saturating_mul(1_000)
            .saturating_add(nsecs / 1_000_000)
    }
}

/// Reads the system monotonic boottime `timespec`, falling back to `CLOCK_MONOTONIC` if needed.
#[cfg(target_os = "linux")]
pub fn boottime_now() -> MonotonicTime
{
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid stack-allocated libc::timespec struct.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut ts) } == 0
    {
        return MonotonicTime { sec: ts.tv_sec, nsec: ts.tv_nsec };
    }
    // SAFETY: `ts` is a valid stack-allocated libc::timespec struct.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) } == 0
    {
        MonotonicTime { sec: ts.tv_sec, nsec: ts.tv_nsec }
    }
    else
    {
        MonotonicTime::default()
    }
}

/// Reads elapsed monotonic time since first call using `std::time::Instant` on non-Linux targets.
#[cfg(not(target_os = "linux"))]
pub fn boottime_now() -> MonotonicTime
{
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let elapsed = EPOCH
        .get_or_init(Instant::now)
        .elapsed();
    MonotonicTime {
        sec: i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
        nsec: i64::from(elapsed.subsec_nanos()),
    }
}

/// Reads the current monotonic boottime in whole seconds (`boottime()` in `zapret2/nfq2/helpers.c`).
pub fn boottime_secs() -> i64
{
    boottime_now().sec
}

/// Reads the system monotonic boottime clock in milliseconds (`boottime_ms()` in `zapret2`).
pub fn boottime_ms() -> u64
{
    boottime_now().as_millis()
}

/// Converts a deadline in boottime milliseconds into an optional wait duration from `now_ms`.
pub fn duration_until(deadline_ms: Option<u64>, now_ms: u64) -> Option<Duration>
{
    let deadline = deadline_ms?;
    if deadline <= now_ms
    {
        Some(Duration::ZERO)
    }
    else
    {
        Some(Duration::from_millis(deadline.saturating_sub(now_ms)))
    }
}

/// Callback-driven non-intercepting timer loop allowing callers to re-borrow their engine between ticks.
pub fn run_no_intercept_callbacks(
    stop: &AtomicBool,
    mut on_tick: impl FnMut(),
    mut is_empty: impl FnMut() -> bool,
    mut next_deadline: impl FnMut() -> Option<u64>,
    mut step_expired: impl FnMut() -> Option<u64>,
)
{
    on_tick();
    if is_empty()
    {
        return;
    }

    let mut deadline_ms = next_deadline();

    while !stop.load(Ordering::Relaxed) && !is_empty()
    {
        on_tick();
        let now = boottime_ms();

        if let Some(deadline) = deadline_ms
            && deadline > now
        {
            let mut remaining_ms = deadline.saturating_sub(now);
            while remaining_ms > 0 && !stop.load(Ordering::Relaxed)
            {
                let slice = remaining_ms.min(MAX_SLEEP_SLICE_MS);
                std::thread::sleep(Duration::from_millis(slice));
                on_tick();
                remaining_ms = remaining_ms.saturating_sub(slice);
            }
        }

        if stop.load(Ordering::Relaxed)
        {
            break;
        }

        deadline_ms = step_expired();
    }
}

/// Minimum timer period allowed by `zapret2` in milliseconds.
pub const MIN_TIMER_PERIOD_MS: u64 = 10;
/// Default maximum concurrent registered timers before new insertions fail cleanly.
pub const DEFAULT_MAX_TIMERS: usize = 4096;

/// Read-only snapshot of timer metadata exposed to Lua `timer_info(name)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerInfo
{
    /// Unique timer identification string.
    pub name: String,
    /// Timer period in milliseconds.
    pub period_ms: u64,
    /// Whether the timer automatically deletes itself after the first activation.
    pub oneshot: bool,
    /// Total number of successful or attempted activations so far.
    pub fires: u64,
}

/// Internal registration record for one active timer.
pub struct TimerEntry
{
    /// Unique timer identification string.
    pub name: String,
    /// Registry key holding the Lua callback function.
    pub func_key: RegistryKey,
    /// Optional registry key holding user-supplied data passed to the callback.
    pub data_key: Option<RegistryKey>,
    /// Configured period in milliseconds (must be >= 10 ms).
    pub period_ms: u64,
    /// Whether the timer automatically deletes itself after firing.
    pub oneshot: bool,
    /// Monotonic boottime timestamp in milliseconds when the timer next activates.
    pub bt_next: u64,
    /// Total activation counter.
    pub fires: u64,
    /// Unique sequence counter identifying this timer instance.
    pub seq: u64,
}

/// Container managing scheduled Lua timers, re-entrant mutations, and deadline tracking.
pub struct TimerPool
{
    /// Registered timers keyed by unique string name.
    timers: BTreeMap<String, TimerEntry>,
    /// Maximum allowed concurrent timers (`0` disables capacity clamping).
    max_timers: usize,
    /// Monotonically increasing sequence generator to distinguish recreated timer instances.
    next_seq: u64,
}

impl Default for TimerPool
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl TimerPool
{
    /// Creates an empty timer pool bounded by [`DEFAULT_MAX_TIMERS`].
    pub fn new() -> Self
    {
        Self::with_max_timers(DEFAULT_MAX_TIMERS)
    }

    /// Creates an empty timer pool capped at `max_timers` concurrent entries (`0` = unbounded).
    pub fn with_max_timers(max_timers: usize) -> Self
    {
        Self { timers: BTreeMap::new(), max_timers, next_seq: 1 }
    }

    /// Returns the configured maximum active timer capacity (`0` = unbounded).
    pub const fn max_timers(&self) -> usize
    {
        self.max_timers
    }

    /// Returns `true` if no timers are currently scheduled.
    pub fn is_empty(&self) -> bool
    {
        self.timers
            .is_empty()
    }

    /// Returns the number of currently scheduled timers.
    pub fn len(&self) -> usize
    {
        self.timers
            .len()
    }

    /// Inserts or replaces a timer identified by `name`.
    ///
    /// Rejects configurations where `period_ms < MIN_TIMER_PERIOD_MS`.
    pub fn set(
        &mut self,
        name: String,
        func_key: RegistryKey,
        period_ms: u64,
        oneshot: bool,
        data_key: Option<RegistryKey>,
        now_ms: u64,
    ) -> Result<(), &'static str>
    {
        if period_ms < MIN_TIMER_PERIOD_MS
        {
            return Err("invalid timer period. must be >=10 ms");
        }
        if !self
            .timers
            .contains_key(&name)
            && self.max_timers > 0
            && self
                .timers
                .len()
                >= self.max_timers
        {
            return Err("timer pool capacity exceeded");
        }

        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .saturating_add(1);
        let bt_next = now_ms.saturating_add(period_ms);

        let entry =
            TimerEntry { name: name.clone(), func_key, data_key, period_ms, oneshot, bt_next, fires: 0, seq };

        self.timers
            .insert(name, entry);
        Ok(())
    }

    /// Removes the timer named `name`, returning `true` if it existed.
    pub fn del(&mut self, name: &str) -> bool
    {
        self.timers
            .remove(name)
            .is_some()
    }

    /// Returns a metadata snapshot for the timer named `name`, or `None` if not found.
    pub fn info(&self, name: &str) -> Option<TimerInfo>
    {
        self.timers
            .get(name)
            .map(|e| TimerInfo {
                name: e.name.clone(),
                period_ms: e.period_ms,
                oneshot: e.oneshot,
                fires: e.fires,
            })
    }

    /// Returns a reference to the registry key for `name`'s Lua callback, if present.
    pub fn get_func_key(&self, name: &str) -> Option<&RegistryKey>
    {
        self.timers
            .get(name)
            .map(|e| &e.func_key)
    }

    /// Returns a sorted list of all active timer names.
    pub fn enum_names(&self) -> Vec<String>
    {
        self.timers
            .keys()
            .cloned()
            .collect()
    }

    /// Computes the earliest monotonic deadline among all registered timers, or `None` if empty.
    pub fn next_deadline_ms(&mut self) -> Option<u64>
    {
        self.timers
            .values()
            .map(|e| e.bt_next)
            .min()
    }

    /// Runs all expired timers against `lua`, gracefully handling re-entrancy and errors.
    ///
    /// Returns the monotonic boottime timestamp of the next earliest activation, or `None`.
    pub fn run_expired(pool_rc: &Rc<RefCell<Self>>, lua: &Lua, mut now_ms: u64) -> Option<u64>
    {
        if now_ms == 0
        {
            now_ms = boottime_ms();
        }

        let mut removed_any = false;
        loop
        {
            let next_to_run = {
                let pool = pool_rc.borrow();
                pool.timers
                    .values()
                    .find(|e| now_ms >= e.bt_next)
                    .map(|e| (e.name.clone(), e.seq, e.oneshot, e.period_ms))
            };

            let Some((name, seq, oneshot, period_ms)) = next_to_run
            else
            {
                break;
            };

            let callback_data = {
                let pool = pool_rc.borrow();
                match pool
                    .timers
                    .get(&name)
                {
                    Some(entry) if entry.seq == seq =>
                    {
                        let func: mlua::Result<Function> = lua.registry_value(&entry.func_key);
                        let data: mlua::Result<Value> = match &entry.data_key
                        {
                            Some(k) => lua.registry_value(k),
                            None => Ok(Value::Nil),
                        };
                        match (func, data)
                        {
                            (Ok(f), Ok(d)) => Some((f, d)),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            };

            let Some((func, data)) = callback_data
            else
            {
                let mut pool = pool_rc.borrow_mut();
                removed_any |= pool
                    .timers
                    .remove(&name)
                    .is_some();
                continue;
            };

            let call_res = func.call::<()>((name.clone(), data));

            let mut pool = pool_rc.borrow_mut();
            if let Some(entry) = pool
                .timers
                .get_mut(&name)
                && entry.seq == seq
            {
                entry.fires = entry
                    .fires
                    .saturating_add(1);
                if call_res.is_err() || oneshot
                {
                    removed_any |= pool
                        .timers
                        .remove(&name)
                        .is_some();
                }
                else
                {
                    entry.bt_next = now_ms.saturating_add(period_ms);
                }
            }
        }

        if removed_any
        {
            lua.expire_registry_values();
        }
        pool_rc
            .borrow_mut()
            .next_deadline_ms()
    }
}
