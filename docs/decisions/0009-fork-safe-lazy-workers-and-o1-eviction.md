# ADR-0009: Post-`fork()` Lazy Workers, $O(1)$ Clock Eviction & Non-Blocking Loopback Auth

## Status

Accepted (extends [ADR-0004](0004-linux-ambient-caps-and-seamless-reexec.md) and [ADR-0005](0005-bounded-conntrack-and-nfqueue-drain-caps.md))

## Date

2026-12-05

## Context

Three concurrency, scalability, and lifecycle invariants surfaced during security and scalability auditing:

1. **Daemon `fork()` vs. eager background threads:** Constructing `AutoConfirmWorker` during `DesyncEngine` initialization spawned an active confirmation thread *before* `nfqws2 --daemon` called `fork()`. Under POSIX `fork()`, only the calling thread survives in the child process, silently orphaning the confirmation worker thread (`tx` sends failing/stalling) and risking allocator/stdio lock deadlocks inherited across `fork()`.
2. **$O(N)$ full-map eviction scans & unbounded Lua state:** `ConntrackPool`, `IpCache`, and `HostFailPool` scanned up to all $65{,}536$ entries linearly when full; `CtrackEntry` eagerly initialized a Lua table (`lua_state`) on every SYN even if no Lua action ever touched the flow; and `TimerPool` and `_G.autostate` in `lua/zapret-auto.lua` lacked hard entry limits.
3. **Head-of-line blocking in accept/wait loops & Web mutation races:** `ControlServer::run_accept_loop` called synchronous `verify_loopback_token` (up to `200 ms` read timeout) directly on the accept thread; `WinDivertIntercepter::poll_step` returned `TimedOut` immediately on `ERROR_IO_PENDING` instead of entering `WaitForSingleObject` once (doubling timeout checks and rounding `Duration::ZERO` up to `1 ms`); and concurrent Web `/api` writes could race `config.toml` saves or spawn `curl` before blocking loopback SSRF targets.

## Decision

1. **Lazy post-`fork()` worker initialization (`src/desync/auto_confirm.rs`):**
   - Keep `AutoConfirmWorker` strictly threadless until the first blocked host passes deduplication inside `try_submit` (`RefCell<Option<ActiveConfirmWorker>>`), guaranteeing workers spawn only inside the post-`fork()` packet loop process. Connect sockets on Linux in non-blocking mode with `SO_MARK` applied before `connect` and bounded via `libc::poll` before clearing `O_NONBLOCK`.
2. **$O(1)$ Clock/FIFO eviction & lazy/capped Lua state ([src/conntrack/pool.rs](../../src/conntrack/pool.rs), [src/conntrack/entry.rs](../../src/conntrack/entry.rs), [src/lists/ipcache.rs](../../src/lists/ipcache.rs), [src/lists/hostfail.rs](../../src/lists/hostfail.rs), [src/timer/pool.rs](../../src/timer/pool.rs), [lua/zapret-auto.lua](../../lua/zapret-auto.lua)):**
   - Replace full linear min-timestamp scans with `VecDeque` second-chance Clock rings in `ConntrackPool` and `IpCache`, and an ordered FIFO queue in `HostFailPool`.
   - Materialize `CtrackEntry::lua_state` lazily via `ensure_lua_state` only inside `ctrack_to_lua`.
   - Cap `TimerPool` at `DEFAULT_MAX_TIMERS = 4096` and `_G.autostate` hosts at `MAX_AUTOSTATE_HOSTS = 4096` with FIFO eviction.
3. **Non-blocking accept/wait paths & Web write serialization ([src/control/server.rs](../../src/control/server.rs), [src/intercepter/windivert.rs](../../src/intercepter/windivert.rs), [src/tools/web/server.rs](../../src/tools/web/server.rs), [src/tools/web/scan_job.rs](../../src/tools/web/scan_job.rs), [src/tools/strat/probe.rs](../../src/tools/strat/probe.rs)):**
   - Offload `verify_loopback_token` onto the spawned client worker thread (still bounded by `MAX_CONTROL_CLIENTS`) so a stalling local peer cannot block subsequent `accept()` calls.
   - Fall straight through to `WaitForSingleObject(event, wait_ms)` when WinDivert `start_recv_ex` returns `Ok(false)` (`ERROR_IO_PENDING`), preserving `Duration::ZERO` waits via `compute_windivert_wait_ms`.
   - Serialize `/api/config` and `/api/domains` updates via `WebServerState::config_write_lock`, join `zapret-web-scan` cleanly during `WebServerHandle::shutdown`/`Drop` with atomic `stop_flag` checks, detach `ipc.emit_event` from mutex locks, and short-circuit `BlockedLocal` in `CurlProbeBackend::probe` before spawning `curl`.

## Alternatives Considered

### Move daemon `fork()` before `DesyncEngine::new`
- **Pros:** Avoids lazy worker initialization altogether.
- **Cons:** Prevents reporting config/Lua/list startup errors to the parent terminal exit code (`daemon_setup` validates profiles, Lua scripts, and privileges cleanly before daemonizing).
- **Rejected:** Lazy post-`fork()` thread spawn preserves clean foreground error reporting on startup while remaining completely `fork()`-safe.

### Separate background eviction timer thread for pools
- **Pros:** Removes eviction checks from `feed`/`update` paths.
- **Cons:** Adds cross-thread mutex contention (`Arc<Mutex<_>>`) on every packet in single-threaded NFQUEUE/WinDivert loops and re-introduces `fork()` hazards.
- **Rejected:** $O(1)$ amortized single-threaded `VecDeque` Clock/FIFO pops stay lock-free on the hot path.

## Consequences

- `AutoConfirmWorker` can safely be constructed before daemonization without leaking or freezing threads across `fork()`.
- Worst-case `ConntrackPool`/`IpCache`/`HostFailPool` insertion stays $O(1)$ amortized under spoofed SYN or churn floods, and idle flows with inactive Lua scripts carry zero `RegistryKey` overhead.
- IPC accept loops stay responsive even against partial/stalled Windows loopback clients, while concurrent Web UI saves/mutations are serialized deterministically.
