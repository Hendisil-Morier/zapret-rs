//! Top-level [`LuaRuntime`] wrapper orchestrating LuaJIT creation, hardening, and script loading.

/// Interior mutability and single-thread sharing for injected packet senders and timestamps.
use std::cell::{Cell, RefCell};
/// Ordered map storing per-action string parameters passed as fallback when uncached.
use std::collections::BTreeMap;
/// Filesystem path handling for loading external Lua files.
use std::path::{Path, PathBuf};
/// Single-thread reference counting for passing [`PacketSender`] into Lua closures.
use std::rc::Rc;

/// Embedded LuaJIT interpreter handle and registry/userdata types.
use mlua::{AnyUserData, Function, Lua, RegistryKey, Value, chunk::ChunkMode};

/// Configuration structs applied when loading blobs, scripts, and verifying desync functions.
use crate::config::{AppConfig, DesyncProfile, LuaInitEntry};
/// Bidirectional connection tracking pool shared between `DesyncEngine` and Lua `conntrack_feed`.
use crate::conntrack::ConntrackPool;
/// Bitwise logic and shift Lua primitives.
use crate::lua::bitwise::register_bitwise_functions;
/// Binary integer packing, byte mutation, random-blob, and hex primitives.
use crate::lua::bytes::register_bytes_functions;
/// Security hardening and protocol/runtime global constants.
use crate::lua::constants::{LuaConfig, harden_lua, register_constants};
/// Cryptographic Lua bindings (`hash`, `aes`, `aes_gcm`, `aes_ctr`, `hkdf`).
use crate::lua::crypto_api::register_crypto_functions;
/// Desync context userdata and Rust host execution helpers (`raw_packet`, `execution_plan`, cutoffs).
use crate::lua::desync_api::{DesyncContextState, create_desync_ctx_userdata, register_desync_functions};
/// Static `action.args` Lua table registry compiler and dynamic substitution fallback.
use crate::lua::desync_encode::{build_action_args_table, compile_static_action_args};
/// POSIX `stat` and calendar time (`localtime`, `gmtime`, `timelocal`, `timegm`) Lua bindings.
use crate::lua::fs_time_api::register_fs_time_functions;
/// Streaming gzip/gunzip Lua bindings (`gunzip_*`, `gzip_*`).
use crate::lua::gzip_api::register_gzip_functions;
/// Packet dissect, reconstruct, checksum, IP string conversion, and rawsend bindings.
use crate::lua::packet_api::{register_packet_functions, register_rawsend_functions};
/// Protocol split marker resolvers and TLS payload mutator bindings.
use crate::lua::protocol_api::register_protocol_functions;
/// Logging, OS metadata, clock, and network inspection Lua bindings.
use crate::lua::system::register_system_functions;
/// Scheduled timer pool and host bindings.
use crate::lua::timer_api::register_timer_functions;
/// Typed packet dissection and reconstruction errors bridged into [`LuaEngineError`].
use crate::packet::types::PacketError;
/// Linux raw socket sender implementation.
#[cfg(target_os = "linux")]
use crate::rawsend::RawSender;
/// Windows WinDivert raw packet injector implementation.
#[cfg(windows)]
use crate::rawsend::WinDivertSender;
/// Abstract packet sender trait and typed raw socket error.
use crate::rawsend::types::{PacketSender, RawSendError};
/// Scheduled timer pool managing active timers and deadlines.
use crate::timer::pool::TimerPool;

/// Self-contained `zapret2`-compatible LuaJIT execution environment.
pub struct LuaRuntime
{
    /// Embedded LuaJIT state initialized with `zapret2` globals and bindings.
    lua: Lua,
    /// Snapshot of runtime configuration flags exposed to Lua.
    config: LuaConfig,
    /// Shared per-packet desync execution context backed by Lua's `ctx` userdata.
    desync_ctx: Rc<RefCell<DesyncContextState>>,
    /// Lua registry handle preserving the singleton `ctx` userdata across packet calls.
    desync_ctx_key: RegistryKey,
    /// Shared bidirectional TCP/UDP connection tracking pool.
    conntrack: Rc<RefCell<ConntrackPool>>,
    /// Scheduled timer pool accessible from Lua and event loops.
    timer_pool: Rc<RefCell<TimerPool>>,
    /// Cached per-profile, per-action Lua callback registry handles for O(1) packet dispatch.
    action_funcs: RefCell<Vec<Vec<RegistryKey>>>,
    /// Cached per-profile, per-action static `arg` Lua table handles (`None` when `%`/`#` dynamic).
    action_args: RefCell<Vec<Vec<Option<RegistryKey>>>>,
    /// Monotonic timestamp in milliseconds of the last completed garbage collection pass.
    last_gc_ms: Cell<u64>,
}

impl LuaRuntime
{
    /// Creates a new [`LuaRuntime`] backed by a real Linux `RawSender`.
    #[cfg(target_os = "linux")]
    pub fn new(config: LuaConfig) -> Result<Self, LuaEngineError>
    {
        let sender: Rc<RefCell<dyn PacketSender>> =
            Rc::new(RefCell::new(RawSender::new(config.bind_fix4, config.bind_fix6)));
        Self::with_sender(config, sender)
    }

    /// Creates a new [`LuaRuntime`] backed by a Windows `WinDivertSender`.
    #[cfg(windows)]
    pub fn new(config: LuaConfig) -> Result<Self, LuaEngineError>
    {
        let sender: Rc<RefCell<dyn PacketSender>> = Rc::new(RefCell::new(WinDivertSender::new()));
        Self::with_sender(config, sender)
    }

    /// Creates a new [`LuaRuntime`] using a caller-supplied [`PacketSender`] (e.g., for testing).
    pub fn with_sender(
        config: LuaConfig,
        sender: Rc<RefCell<dyn PacketSender>>,
    ) -> Result<Self, LuaEngineError>
    {
        let lua = Lua::new();
        harden_lua(&lua)?;
        register_constants(&lua, &config)?;
        register_bitwise_functions(&lua)?;
        register_bytes_functions(&lua)?;
        register_crypto_functions(&lua)?;
        register_gzip_functions(&lua)?;
        register_fs_time_functions(&lua)?;
        register_packet_functions(&lua)?;
        register_protocol_functions(&lua)?;
        register_system_functions(&lua, &config)?;
        register_rawsend_functions(&lua, &config, sender)?;

        let desync_ctx = Rc::new(RefCell::new(DesyncContextState::default()));
        let conntrack = Rc::new(RefCell::new(ConntrackPool::new(config.ctrack_timeouts)));
        register_desync_functions(&lua, &config, Rc::clone(&desync_ctx), Rc::clone(&conntrack))?;

        let timer_pool = Rc::new(RefCell::new(TimerPool::new()));
        register_timer_functions(&lua, Rc::clone(&timer_pool))?;

        let desync_ctx_key = create_desync_ctx_userdata(&lua, Rc::clone(&desync_ctx))?;

        Ok(Self {
            lua,
            config,
            desync_ctx,
            desync_ctx_key,
            conntrack,
            timer_pool,
            action_funcs: RefCell::new(Vec::new()),
            action_args: RefCell::new(Vec::new()),
            last_gc_ms: Cell::new(0),
        })
    }

    /// Returns a shared reference to the underlying `mlua::Lua` state.
    pub fn lua(&self) -> &Lua
    {
        &self.lua
    }

    /// Returns the runtime configuration active in this Lua environment.
    pub fn config(&self) -> &LuaConfig
    {
        &self.config
    }

    /// Returns the shared handle controlling the active Lua desync context state.
    pub fn desync_ctx_state(&self) -> &Rc<RefCell<DesyncContextState>>
    {
        &self.desync_ctx
    }

    /// Returns the shared handle controlling the connection tracking pool.
    pub fn conntrack(&self) -> &Rc<RefCell<ConntrackPool>>
    {
        &self.conntrack
    }

    /// Returns the shared handle controlling registered timers.
    pub fn timer_pool(&self) -> &Rc<RefCell<TimerPool>>
    {
        &self.timer_pool
    }

    /// Performs periodic Lua garbage collection if configured interval has elapsed.
    pub fn do_gc(&self, now_ms: u64)
    {
        if self
            .config
            .lua_gc_sec
            > 0
        {
            let interval_ms = self
                .config
                .lua_gc_sec
                .saturating_mul(1000);
            let last = self
                .last_gc_ms
                .get();
            if now_ms.saturating_sub(last) >= interval_ms
            {
                let _ = self
                    .lua
                    .gc_collect();
                self.last_gc_ms
                    .set(now_ms);
            }
        }
    }

    /// Fetches the singleton `desync_ctx` userdata handle stored in Lua's registry.
    pub fn desync_ctx_userdata(&self) -> mlua::Result<AnyUserData>
    {
        self.lua
            .registry_value(&self.desync_ctx_key)
    }

    /// Registers a named binary blob global variable directly into Lua's `_G`.
    pub fn set_blob(&self, name: &str, data: &[u8]) -> Result<(), LuaEngineError>
    {
        let lua_str = self
            .lua
            .create_string(data)?;
        self.lua
            .globals()
            .set(name, lua_str)?;
        Ok(())
    }

    /// Verifies that every action function referenced by `profiles` exists and caches registry keys.
    pub fn verify_desync_functions(&self, profiles: &[DesyncProfile]) -> Result<(), LuaEngineError>
    {
        let globals = self
            .lua
            .globals();
        let mut cached = Vec::with_capacity(profiles.len());
        let mut cached_args = Vec::with_capacity(profiles.len());
        for profile in profiles
        {
            let mut funcs = Vec::with_capacity(
                profile
                    .actions
                    .len(),
            );
            let mut arg_templates = Vec::with_capacity(
                profile
                    .actions
                    .len(),
            );
            for action in &profile.actions
            {
                let Value::Function(func) = globals.get::<Value>(
                    action
                        .func
                        .as_str(),
                )?
                else
                {
                    return Err(LuaEngineError::MissingFunction(
                        action
                            .func
                            .clone(),
                    ));
                };
                funcs.push(
                    self.lua
                        .create_registry_value(func)?,
                );
                arg_templates.push(compile_static_action_args(&self.lua, &action.args)?);
            }
            cached.push(funcs);
            cached_args.push(arg_templates);
        }
        self.action_funcs
            .replace(cached);
        self.action_args
            .replace(cached_args);
        self.lua
            .expire_registry_values();
        Ok(())
    }

    /// Resolves `desync.arg` from cached static table handles, falling back to `fallback_args`.
    pub fn resolve_cached_action_args(
        &self,
        profile_slot: usize,
        action_slot: usize,
        fallback_args: &BTreeMap<String, String>,
        desync_tbl: Option<&mlua::Table>,
    ) -> mlua::Result<Option<mlua::Table>>
    {
        if let Some(Some(key)) = self
            .action_args
            .borrow()
            .get(profile_slot)
            .and_then(|v| v.get(action_slot))
        {
            return self
                .lua
                .registry_value::<mlua::Table>(key)
                .map(Some);
        }
        build_action_args_table(&self.lua, fallback_args, desync_tbl, true)
    }

    /// Resolves cached [`Function`] for `(profile_slot, action_slot)`, falling back to `_G` if uncached.
    pub fn resolve_cached_action(
        &self,
        profile_slot: usize,
        action_slot: usize,
        func_name: &str,
    ) -> Result<Function, String>
    {
        if let Some(key) = self
            .action_funcs
            .borrow()
            .get(profile_slot)
            .and_then(|v| v.get(action_slot))
        {
            return self
                .lua
                .registry_value(key)
                .map_err(|e| format!("failed to resolve '{func_name}': {e}"));
        }
        let val = self
            .lua
            .globals()
            .get::<Value>(func_name)
            .map_err(|e| format!("failed to resolve '{func_name}': {e}"))?;
        let Value::Function(func) = val
        else
        {
            return Err(format!("desync function '{func_name}' does not exist"));
        };
        Ok(func)
    }

    /// Loads `config.blobs`, executes `config.lua_init` scripts, and verifies profile action functions.
    pub fn apply_app_config(&self, config: &AppConfig) -> Result<(), LuaEngineError>
    {
        for (name, data) in &config.blobs
        {
            self.set_blob(name, data)?;
        }
        for entry in &config.lua_init
        {
            match entry
            {
                LuaInitEntry::File(path) => self.exec_file(path)?,
                LuaInitEntry::Inline(code) => self.exec_str(code)?,
            }
        }
        self.verify_desync_functions(&config.profiles)?;
        Ok(())
    }

    /// Evaluates an inline Lua source string against this runtime (text chunks only).
    pub fn exec_str(&self, code: &str) -> Result<(), LuaEngineError>
    {
        self.lua
            .load(code)
            .set_mode(ChunkMode::Text)
            .exec()?;
        Ok(())
    }

    /// Reads and executes a Lua script file from `path` using text mode only.
    pub fn exec_file(&self, path: &Path) -> Result<(), LuaEngineError>
    {
        let (resolved, source) = match std::fs::read(path)
        {
            Ok(bytes) => (path.to_path_buf(), bytes),
            Err(orig_err) if orig_err.kind() == std::io::ErrorKind::NotFound =>
            {
                if let Some((alt, bytes)) = fallback_lua_read(path)
                {
                    (alt, bytes)
                }
                else
                {
                    return Err(orig_err.into());
                }
            }
            Err(err) => return Err(err.into()),
        };
        self.lua
            .load(&source)
            .set_name(resolved.to_string_lossy())
            .set_mode(ChunkMode::Text)
            .exec()?;
        Ok(())
    }
}

/// Probes installed/sibling Lua directories when a configured `zapret-*.lua` path moved.
///
/// Relative `./lua` in the caller's working directory is never probed automatically.
fn fallback_lua_read(missing: &Path) -> Option<(PathBuf, Vec<u8>)>
{
    let fname = missing
        .file_name()?
        .to_str()?;
    if !fname.starts_with("zapret-") || !fname.ends_with(".lua")
    {
        return None;
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(
            dir.join("lua")
                .join(fname),
        );
        if let Some(prefix) = dir.parent()
        {
            candidates.push(
                prefix
                    .join("share")
                    .join("zapret-rs")
                    .join("lua")
                    .join(fname),
            );
        }
    }
    candidates.push(PathBuf::from("/usr/local/share/zapret-rs/lua").join(fname));
    candidates.push(PathBuf::from("/usr/share/zapret-rs/lua").join(fname));
    for cand in candidates
    {
        if let Ok(bytes) = std::fs::read(&cand)
        {
            return Some((cand, bytes));
        }
    }
    None
}

impl Drop for LuaRuntime
{
    /// Clears conntrack entries, cached action keys, and `ctx.ctrack` before `Lua` drops.
    fn drop(&mut self)
    {
        self.action_funcs
            .borrow_mut()
            .clear();
        self.desync_ctx
            .borrow_mut()
            .ctrack = None;
        self.conntrack
            .borrow_mut()
            .clear();
    }
}

/// Unified error enum surfaced by the `zapret-rs` LuaJIT runtime.
#[derive(Debug, thiserror::Error)]
pub enum LuaEngineError
{
    /// Embedded LuaJIT error raised during script loading or execution.
    #[error("Lua engine error: {0}")]
    Lua(#[from] mlua::Error),

    /// Filesystem I/O failure when loading Lua scripts or blob files.
    #[error("Lua script I/O failed: {0}")]
    Io(#[from] std::io::Error),

    /// Packet dissection, checksum, or reconstruction failure bridged to Lua.
    #[error("Packet operation failed: {0}")]
    Packet(#[from] PacketError),

    /// Raw socket transmission failure triggered from Lua `rawsend`.
    #[error("Raw send failed: {0}")]
    RawSend(#[from] RawSendError),

    /// Configured Lua desync function does not exist in `_G` as a callable function.
    #[error("desync function '{0}' does not exist")]
    MissingFunction(String),
}
