//! Optional non-blocking background TCP/TLS/HTTP active confirmation for autohostlist candidates.

/// Single-thread lazy worker initialization avoiding thread spawns prior to daemon `fork()`.
use std::cell::RefCell;
/// Thread-safe deduplicated in-flight host set shared with the worker thread.
use std::collections::HashSet;
/// Buffered read/write I/O traits and error classifications for active probes.
use std::io::{ErrorKind, Read, Write};
/// Standard library TCP socket primitives for short-timeout DPI confirmation probes.
use std::net::{IpAddr, SocketAddr, TcpStream};
/// Safe owned file descriptor wrapper and raw fd conversion for pre-`connect` socket setup.
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
/// Single-thread reference counting for accessing profile autolist handles on the packet thread.
use std::rc::Rc;
/// Bounded worker queue and lock-free result drain channel.
use std::sync::{
    Arc, Mutex,
    mpsc::{self, Receiver, SyncSender},
};
/// Background worker thread handle cleanly joined on drop.
use std::thread::{self, JoinHandle};
/// Connect and read/write bounds preventing hung sockets.
use std::time::Duration;
/// Monotonic deadline tracking for non-blocking `connect()` + `poll()` timeout waits.
#[cfg(target_os = "linux")]
use std::time::Instant;

/// Default TLS ClientHello template re-targeted to each candidate SNI via `tls_mod`.
use crate::config::{DesyncProfile, FAKE_TLS_CLIENTHELLO_DEFAULT};
/// Desync profile runtime state containing fail pool and writable autolist handles.
use crate::desync::profile_state::ProfileRuntime;
/// Shared autohostlist promotion, debug-logging, and failure reset helpers.
use crate::lists::{AutoHostlistAction, AutoHostlistRecordCtx, promote_autohost, reset_autohost_failure};
/// L7 protocol tags, TLS/HTTP DPI-block detectors, and TLS ClientHello SNI mutator.
use crate::protocol::{
    FAKE_TLS_MOD_RND, FAKE_TLS_MOD_SNI, FakeTlsMod, L7Proto, http_reply_looks_like_dpi_block, is_http_reply,
    is_tls_fatal_alert, is_tls_server_hello_partial, tls_mod,
};
/// Boottime monotonic seconds clock recorded alongside promoted autohostlist entries.
use crate::timer::boottime_secs;

/// Maximum queued background confirmation requests before new probes are skipped.
const MAX_CONFIRM_QUEUE: usize = 32;
/// Connect and read timeout bounding each background confirmation socket.
const DEFAULT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum server reply bytes read when inspecting a plain confirmation handshake.
const MAX_PROBE_READ_BYTES: usize = 2048;

/// Queued verification task emitted when a host records a passive failure under `confirm_block`.
#[derive(Debug, Clone)]
pub(crate) struct AutoConfirmRequest
{
    /// Zero-based profile slot at the time the passive failure occurred.
    pub(crate) profile_slot: usize,
    /// Stable 1-based `DesyncProfile::index` guarding against stale results after hot-reload.
    pub(crate) profile_index: u32,
    /// Normalized candidate hostname or IP literal.
    pub(crate) host: String,
    /// Whether `host` is an IP literal (`no_subdomains`).
    pub(crate) host_is_ip: bool,
    /// Remote server IP observed on the failing flow.
    pub(crate) dst_ip: IpAddr,
    /// Remote destination port observed on the failing flow.
    pub(crate) dst_port: u16,
    /// L7 protocol (`Tls` or `Http`) selecting ClientHello vs HTTP `HEAD` probe payload.
    pub(crate) l7proto: L7Proto,
}

/// Asynchronous probe verdict returned from the background worker to the packet thread.
#[derive(Debug, Clone)]
pub(crate) struct AutoConfirmResult
{
    /// Zero-based profile slot originally targeted.
    profile_slot: usize,
    /// Stable 1-based `DesyncProfile::index` matching the target profile.
    profile_index: u32,
    /// Candidate hostname or IP literal.
    host: String,
    /// Whether `host` is an IP literal (`no_subdomains`).
    host_is_ip: bool,
    /// Flow L7 protocol recorded for debug logs.
    l7proto: L7Proto,
    /// `true` when DPI interference was observed, `false` when direct reachability succeeded.
    confirmed_blocked: bool,
}

/// Applies Linux `SO_MARK` onto an open probe socket fd before `connect()` so NFQUEUE skips its `SYN`.
#[cfg(target_os = "linux")]
fn apply_probe_fwmark(fd: libc::c_int, fwmark: u32)
{
    if fwmark == 0
    {
        return;
    }
    let mark = fwmark as libc::c_int;
    // SAFETY: `fd` is an open socket owned by `connect_probe_stream` and `mark` is stack storage.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw const mark).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0
    {
        let err = std::io::Error::last_os_error();
        eprintln!("auto-confirm WARNING: setsockopt(SO_MARK, 0x{fwmark:x}) failed: {err}");
    }
}

/// Polls a non-blocking TCP socket for connection completion within `timeout`, handling `EINTR`.
#[cfg(target_os = "linux")]
fn wait_connect_poll(fd: libc::c_int, timeout: Duration) -> bool
{
    let deadline = Instant::now() + timeout;
    loop
    {
        let rem = deadline.saturating_duration_since(Instant::now());
        let wait_ms = rem
            .as_millis()
            .min(libc::c_int::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        // SAFETY: `pfd` is valid stack storage pointing to a live socket fd.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, wait_ms) };
        if rc < 0
        {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) && !rem.is_zero()
            {
                continue;
            }
            return false;
        }
        if rc == 0 || (pfd.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) == 0
        {
            return false;
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `so_err` and `len` match `SOL_SOCKET`/`SO_ERROR` output types.
        let err_rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        return err_rc == 0 && so_err == 0;
    }
}

/// Initiates a non-blocking `connect()` to `addr` on `fd` and waits up to `timeout` for completion.
#[cfg(target_os = "linux")]
fn connect_probe_socket(fd: libc::c_int, addr: SocketAddr, timeout: Duration) -> bool
{
    let rc = match addr
    {
        SocketAddr::V4(v4) =>
        {
            // SAFETY: zero-initialization is valid for C POD `sockaddr_in`.
            let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            raw.sin_family = libc::AF_INET as libc::sa_family_t;
            raw.sin_port = v4
                .port()
                .to_be();
            raw.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(
                    v4.ip()
                        .octets(),
                ),
            };
            // SAFETY: `raw` is a properly initialized `sockaddr_in` matching its size.
            unsafe {
                libc::connect(
                    fd,
                    (&raw const raw).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) =>
        {
            // SAFETY: zero-initialization is valid for C POD `sockaddr_in6`.
            let mut raw: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            raw.sin6_port = v6
                .port()
                .to_be();
            raw.sin6_flowinfo = v6.flowinfo();
            raw.sin6_addr = libc::in6_addr {
                s6_addr: v6
                    .ip()
                    .octets(),
            };
            raw.sin6_scope_id = v6.scope_id();
            // SAFETY: `raw` is a properly initialized `sockaddr_in6` matching its size.
            unsafe {
                libc::connect(
                    fd,
                    (&raw const raw).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc == 0
    {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS)
        && wait_connect_poll(fd, timeout)
}

/// Connects a TCP probe stream while applying `SO_MARK` before the outbound `SYN` leaves on Linux.
#[cfg(target_os = "linux")]
fn connect_probe_stream(addr: SocketAddr, desync_fwmark: u32, timeout: Duration) -> Option<TcpStream>
{
    let domain = match addr
    {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: `socket` uses valid Linux constants; the descriptor is wrapped immediately in `OwnedFd`.
    let raw_fd =
        unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0
    {
        return None;
    }
    // SAFETY: `raw_fd` was opened above and ownership transfers strictly to `owned_fd`.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    apply_probe_fwmark(owned_fd.as_raw_fd(), desync_fwmark);
    if !connect_probe_socket(owned_fd.as_raw_fd(), addr, timeout)
    {
        return None;
    }
    // SAFETY: `owned_fd` is live; clearing `O_NONBLOCK` restores blocking `SO_RCVTIMEO`/`SO_SNDTIMEO` reads.
    let restored = unsafe {
        let flags = libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFL);
        flags >= 0 && libc::fcntl(owned_fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) >= 0
    };
    restored.then(|| TcpStream::from(owned_fd))
}

/// Connects a TCP probe stream with `timeout` on targets lacking Linux `SO_MARK` pre-connect setup.
#[cfg(not(target_os = "linux"))]
fn connect_probe_stream(addr: SocketAddr, _desync_fwmark: u32, timeout: Duration) -> Option<TcpStream>
{
    TcpStream::connect_timeout(&addr, timeout).ok()
}

/// Builds an un-desynced TLS ClientHello (retargeted SNI) or HTTP `HEAD` probe for active verification.
fn build_confirm_probe_payload(host: &str, l7proto: L7Proto) -> Option<Vec<u8>>
{
    match l7proto
    {
        L7Proto::Tls =>
        {
            let modifier =
                FakeTlsMod { sni: host.to_owned(), mod_flags: FAKE_TLS_MOD_RND | FAKE_TLS_MOD_SNI };
            tls_mod(&modifier, None, &FAKE_TLS_CLIENTHELLO_DEFAULT)
        }
        L7Proto::Http => Some(
            format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n")
                .into_bytes(),
        ),
        _ => None,
    }
}

/// Probes `(dst_ip, dst_port)` with a plain ClientHello/HTTP `HEAD` to distinguish DPI interference from healthy origins.
///
/// Returns `Some(true)` on confirmed DPI block (`RST`, TLS Fatal Alert, DPI block page, early `FIN`, or handshake-then-stall),
/// `Some(false)` on healthy server handshake/response, or `None` when TCP connect fails or L7 is unsupported.
pub fn probe_endpoint_for_dpi(
    dst_ip: IpAddr,
    dst_port: u16,
    host: &str,
    host_is_ip: bool,
    l7proto: L7Proto,
    desync_fwmark: u32,
    timeout: Duration,
) -> Option<bool>
{
    if dst_port == 0
    {
        return None;
    }
    let payload = build_confirm_probe_payload(host, l7proto)?;
    let addr = SocketAddr::new(dst_ip, dst_port);
    let mut stream = connect_probe_stream(addr, desync_fwmark, timeout)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    if let Err(err) = stream.write_all(&payload)
    {
        return matches!(
            err.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
        )
        .then_some(true);
    }

    let mut buf = [0u8; MAX_PROBE_READ_BYTES];
    match stream.read(&mut buf)
    {
        Ok(0) => Some(true),
        Ok(n) =>
        {
            let reply = &buf[..n];
            match l7proto
            {
                L7Proto::Tls if is_tls_fatal_alert(reply) => Some(true),
                L7Proto::Tls if is_tls_server_hello_partial(reply) => Some(false),
                L7Proto::Http if http_reply_looks_like_dpi_block(reply, host, host_is_ip) => Some(true),
                L7Proto::Http if is_http_reply(reply) => Some(false),
                _ => None,
            }
        }
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::WouldBlock
                    | ErrorKind::TimedOut
            ) =>
        {
            Some(true)
        }
        Err(_) => None,
    }
}

/// Active background worker handles created lazily on first queued probe after any daemon `fork()`.
struct ActiveConfirmWorker
{
    /// Bounded queue submitting probe requests from the packet thread (`None` after shutdown).
    tx: Option<SyncSender<AutoConfirmRequest>>,
    /// Lock-free result receiver drained between packets.
    rx: Receiver<AutoConfirmResult>,
    /// Deduplicated in-flight `(profile_index, lowercase_host)` keys preventing burst probe storms
    /// while letting distinct profiles probe the same host independently.
    in_flight: Arc<Mutex<HashSet<(u32, String)>>>,
    /// Background worker thread joined gracefully when dropped.
    join: Option<JoinHandle<()>>,
}

impl ActiveConfirmWorker
{
    /// Spawns the background DPI confirmation worker thread using `desync_fwmark` on Linux probes.
    fn spawn(desync_fwmark: u32) -> Self
    {
        let (req_tx, req_rx) = mpsc::sync_channel::<AutoConfirmRequest>(MAX_CONFIRM_QUEUE);
        let (res_tx, res_rx) = mpsc::channel::<AutoConfirmResult>();
        let in_flight = Arc::new(Mutex::new(HashSet::<(u32, String)>::new()));
        let flight_bg = Arc::clone(&in_flight);

        let join = thread::Builder::new()
            .name("zapret-autoconfirm".to_owned())
            .spawn(move || {
                while let Ok(req) = req_rx.recv()
                {
                    let probe_res = probe_endpoint_for_dpi(
                        req.dst_ip,
                        req.dst_port,
                        &req.host,
                        req.host_is_ip,
                        req.l7proto,
                        desync_fwmark,
                        DEFAULT_CONFIRM_TIMEOUT,
                    );
                    if let Ok(mut guard) = flight_bg.lock()
                    {
                        guard.remove(&(
                            req.profile_index,
                            req.host
                                .clone(),
                        ));
                    }
                    if let Some(confirmed_blocked) = probe_res
                        && res_tx
                            .send(AutoConfirmResult {
                                profile_slot: req.profile_slot,
                                profile_index: req.profile_index,
                                host: req.host,
                                host_is_ip: req.host_is_ip,
                                l7proto: req.l7proto,
                                confirmed_blocked,
                            })
                            .is_err()
                    {
                        break;
                    }
                }
            })
            .ok();

        Self { tx: Some(req_tx), rx: res_rx, in_flight, join }
    }
}

impl Drop for ActiveConfirmWorker
{
    fn drop(&mut self)
    {
        self.tx.take();
        if let Some(handle) = self
            .join
            .take()
        {
            let _ = handle.join();
        }
    }
}

/// Non-blocking lazy background worker verifying candidate autohostlist failures out-of-band.
pub(crate) struct AutoConfirmWorker
{
    /// Firewall mark (`SO_MARK`) applied before connecting probe sockets on Linux.
    desync_fwmark: u32,
    /// Worker handle initialized on first `try_submit` so pre-`fork()` construction stays single-threaded.
    active: RefCell<Option<ActiveConfirmWorker>>,
}

impl AutoConfirmWorker
{
    /// Prepares a lazy DPI confirmation worker when at least one profile enables `confirm_block`.
    pub(crate) fn for_profiles(profiles: &[Rc<DesyncProfile>], desync_fwmark: u32) -> Option<Self>
    {
        profiles
            .iter()
            .any(|p| {
                p.lists
                    .hostlist_auto
                    .is_some()
                    && p.lists
                        .hostlist_auto_settings
                        .confirm_block
            })
            .then(|| Self { desync_fwmark, active: RefCell::new(None) })
    }

    /// Lazily spawns the background thread if needed and enqueues `req` without blocking.
    pub(crate) fn try_submit(&self, req: AutoConfirmRequest)
    {
        if !matches!(req.l7proto, L7Proto::Tls | L7Proto::Http) || req.dst_port == 0
        {
            return;
        }
        let mut active = self
            .active
            .borrow_mut();
        let worker = active.get_or_insert_with(|| ActiveConfirmWorker::spawn(self.desync_fwmark));
        let Some(tx) = &worker.tx
        else
        {
            return;
        };
        let key = (
            req.profile_index,
            req.host
                .clone(),
        );
        {
            let Ok(mut guard) = worker
                .in_flight
                .lock()
            else
            {
                return;
            };
            if !guard.insert(key.clone())
            {
                return;
            }
        }
        if tx
            .try_send(req.clone())
            .is_err()
            && let Ok(mut guard) = worker
                .in_flight
                .lock()
        {
            guard.remove(&key);
        }
    }

    /// Drains all completed confirmation results and promotes or resets matching profile entries.
    pub(crate) fn drain_and_apply(
        &self,
        profiles: &[Rc<DesyncProfile>],
        runtimes: &[ProfileRuntime],
        debug_log: Option<&std::path::Path>,
    )
    {
        let active = self
            .active
            .borrow();
        let Some(worker) = active.as_ref()
        else
        {
            return;
        };
        while let Ok(res) = worker
            .rx
            .try_recv()
        {
            let Some(profile) = profiles.get(res.profile_slot)
            else
            {
                continue;
            };
            if profile.index != res.profile_index
            {
                continue;
            }
            let rt = &runtimes[res.profile_slot];
            if res.confirmed_blocked
            {
                let Some(autolist_file) = &rt.autolist
                else
                {
                    continue;
                };
                let mut pool = rt
                    .fail_pool
                    .borrow_mut();
                let ctx = AutoHostlistRecordCtx {
                    settings: &profile
                        .lists
                        .hostlist_auto_settings,
                    fail_pool: &mut pool,
                    hostlists: &rt.hostlists,
                    autolist_file,
                    debug_log,
                    profile_n: profile.index,
                    profile_name: profile
                        .name
                        .as_deref()
                        .unwrap_or("noname"),
                    client_label: "auto-confirm",
                    l7proto: res.l7proto,
                    now_sec: boottime_secs(),
                };
                if promote_autohost(&ctx, &res.host, res.host_is_ip) == AutoHostlistAction::AddedToList
                {
                    pool.reset(&res.host);
                }
            }
            else
            {
                let mut pool = rt
                    .fail_pool
                    .borrow_mut();
                let _ = reset_autohost_failure(
                    &mut pool,
                    &res.host,
                    debug_log,
                    profile.index,
                    profile
                        .name
                        .as_deref()
                        .unwrap_or("noname"),
                    "auto-confirm",
                    res.l7proto,
                );
            }
        }
    }
}
