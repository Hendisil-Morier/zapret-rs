//! Tests for relocating missing bundled `lua_init` scripts and systemd failure diagnostics.

use std::fs;
use std::path::PathBuf;

use zapret_rs::config::{AppConfig, LuaInitEntry};
use zapret_rs::tools::{
    extract_bundled_lua, heal_missing_lua_init_entries, heal_missing_lua_init_toml,
    relocate_missing_lua_in_dir,
};
use zapret_rs::tui::daemon::launch::extract_systemd_failure_detail;

#[test]
fn relocates_missing_bundled_lua_scripts_while_leaving_existing_and_custom_scripts_alone()
{
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_lua_heal_{}_{nanos}", std::process::id()));
    let active_lua = dir.join("sys_lua");
    let custom_dir = dir.join("custom");
    fs::create_dir_all(&custom_dir).expect("mkdir");
    extract_bundled_lua(&active_lua).expect("extract bundled");

    let custom_script = custom_dir.join("my-custom.lua");
    fs::write(&custom_script, "-- custom").expect("write custom");

    let stale_lib = PathBuf::from("/nonexistent/.local/share/zapret-rs/lua/zapret-lib.lua");
    let stale_custom = PathBuf::from("/nonexistent/user/hook.lua");
    assert!(relocate_missing_lua_in_dir(&stale_lib, &active_lua).is_some());
    assert!(relocate_missing_lua_in_dir(&stale_custom, &active_lua).is_none());
    assert!(relocate_missing_lua_in_dir(&custom_script, &active_lua).is_none());

    let mut entries = vec![
        LuaInitEntry::File(stale_lib),
        LuaInitEntry::File(custom_script.clone()),
        LuaInitEntry::File(stale_custom.clone()),
    ];
    assert!(heal_missing_lua_init_entries(&mut entries, Some(&active_lua)));
    assert_eq!(
        entries[0],
        LuaInitEntry::File(fs::canonicalize(active_lua.join("zapret-lib.lua")).expect("canon"))
    );
    assert_eq!(entries[1], LuaInitEntry::File(custom_script));
    assert_eq!(entries[2], LuaInitEntry::File(stale_custom));

    let raw_toml = r#"
qnum = 200
fwmark = 0x40000000
lua_init = [
  "/nonexistent/.local/share/zapret-rs/lua/zapret-lib.lua",
  "/nonexistent/.local/share/zapret-rs/lua/zapret-antidpi.lua",
]
"#;
    let healed = heal_missing_lua_init_toml(raw_toml, Some(&active_lua)).expect("healed toml");
    let parsed = AppConfig::from_toml_str(&healed, None).expect("valid after heal");
    assert!(
        parsed
            .lua_init
            .iter()
            .all(|e| matches!(e, LuaInitEntry::File(p) if p.is_file()))
    );
    // Already-valid TOML returns `None` to avoid needless writes.
    assert!(heal_missing_lua_init_toml(&healed, Some(&active_lua)).is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extracts_meaningful_systemd_failure_detail_skipping_wrapper_lines()
{
    let sample = "\
Scheduled restart job, restart counter is at 10.
Started zapret-rs nfqws2 DPI Desync Daemon.
nfqws2 error: cannot open Lua init script '/home/u/.local/share/zapret-rs/lua/zapret-lib.lua': No such file or directory (os error 2)
Main process exited, code=exited, status=1/FAILURE
Failed with result 'exit-code'.
";
    assert_eq!(
        extract_systemd_failure_detail(sample).as_deref(),
        Some(
            "nfqws2 error: cannot open Lua init script '/home/u/.local/share/zapret-rs/lua/zapret-lib.lua': No such file or directory (os error 2)"
        )
    );
    assert!(extract_systemd_failure_detail("   \n\n ").is_none());
}
