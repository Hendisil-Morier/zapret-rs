//! Integration tests for `zapret-auto.lua` nil-`track` guards and `_G.autostate` capacity limits.

/// Shared capturing sender and inline Lua/engine test runner.
mod common;

/// Interior mutability for sharing [`CapturingSender`] with [`DesyncEngine`].
use std::cell::RefCell;
/// Directory path pointing to bundled `lua/*.lua` scripts.
use std::path::Path;
/// Single-thread reference counting for injecting [`CapturingSender`] into [`DesyncEngine`].
use std::rc::Rc;

/// Mock [`PacketSender`] passed to [`DesyncEngine::with_sender`].
use common::CapturingSender;
/// TOML config loader referencing bundled `lua/` scripts.
use zapret_rs::config::AppConfig;
/// Stateful DPI desync engine hosting the Lua runtime under test.
use zapret_rs::desync::DesyncEngine;
/// Abstract packet sender trait implemented by [`CapturingSender`].
use zapret_rs::rawsend::PacketSender;

/// Workspace `lua/` directory containing `zapret-lib.lua` and `zapret-auto.lua`.
const LUA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/lua");

/// Instantiates [`DesyncEngine`] from inline TOML against bundled `lua/` scripts.
fn engine_from_toml(toml_str: &str) -> DesyncEngine
{
    let cfg = AppConfig::from_toml_str(toml_str, Some(Path::new(LUA_DIR))).expect("valid TOML config");
    let sender: Rc<RefCell<dyn PacketSender>> = Rc::new(RefCell::new(CapturingSender::default()));
    DesyncEngine::with_sender(&cfg, sender).expect("DesyncEngine initializes")
}

/// Verifies `standard_failure_detector` handles `http_reply` redirects cleanly when `ctrack_disable = true`.
#[test]
fn standard_failure_detector_tolerates_nil_track_on_http_reply()
{
    let toml = r#"
ctrack_disable = true
lua_init = ["zapret-lib.lua", "zapret-auto.lua"]
[[profiles]]
filter_tcp = ["80"]
[[profiles.actions]]
func = "circular"
in_range = "a"
"#;
    let eng = engine_from_toml(toml);
    let ok: bool = eng
        .runtime()
        .lua()
        .load(
            r#"
local triggered = standard_failure_detector({
    outgoing = false,
    l7payload = "http_reply",
    track = nil,
    arg = {},
    dis = {
        tcp = { th_flags = TH_ACK + TH_PUSH, th_seq = 1, th_ack = 1 },
        payload = "HTTP/1.1 302 Found\r\nLocation: http://block.example/\r\n\r\n"
    }
}, {})
return triggered == false
"#,
        )
        .eval()
        .expect("standard_failure_detector runs cleanly without track");
    assert!(ok);
}

/// Verifies `automate_host_record` caps `_G.autostate[askey]` entries when churning beyond `max_hosts`.
#[test]
fn autostate_evicts_oldest_hosts_past_capacity()
{
    let toml = r#"
lua_init = ["zapret-lib.lua", "zapret-auto.lua"]
[[profiles]]
filter_tcp = ["80"]
[[profiles.actions]]
func = "circular"
in_range = "a"
"#;
    let eng = engine_from_toml(toml);
    let bounded_ok: bool = eng
        .runtime()
        .lua()
        .load(
            r#"
autostate = nil
for i = 1, 10 do
    local rec = automate_host_record({
        func_instance = "cap_inst",
        arg = { max_hosts = 4 },
        track = { hostname = "h" .. i .. ".example" }
    })
    rec.seen = i
end
local count = 0
for _ in pairs(autostate["cap_inst"]) do
    count = count + 1
end
return count == 4 and autostate["cap_inst"]["h1.example"] == nil and autostate["cap_inst"]["h10.example"].seen == 10
"#,
        )
        .eval()
        .expect("autostate capacity eviction runs cleanly");
    assert!(bounded_ok);
}
