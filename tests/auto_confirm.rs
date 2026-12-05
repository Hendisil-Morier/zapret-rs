//! Integration tests for lazy `AutoConfirmWorker` lifecycle and pre-connect probe sockets.

/// Socket I/O traits and loopback server simulation for active DPI probe timing checks.
use std::io::{Read, Write};
/// Loopback addresses and listeners for IPv4 probe verification.
use std::net::{IpAddr, Ipv4Addr, TcpListener};
/// Path construction for temporary autohostlist test files.
use std::path::PathBuf;
/// Background mock server threads and brief server response delays.
use std::thread;
/// Short connect/read timeouts exercised by `probe_endpoint_for_dpi`.
use std::time::Duration;

/// Application configuration model parsed from inline TOML.
use zapret_rs::config::{AppConfig, L7Proto};
/// Desync engine construction and active DPI probe entrypoint under test.
use zapret_rs::desync::{DesyncEngine, probe_endpoint_for_dpi};

/// Creates an empty temporary directory scoped to the current PID and test label.
fn clean_temp_dir(label: &str) -> PathBuf
{
    let dir = std::env::temp_dir().join(format!("zapret-rs-ac-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Counts live threads in the current process whose `/proc/self/task/*/comm` matches `target`.
#[cfg(target_os = "linux")]
fn count_process_threads_named(target: &str) -> usize
{
    let Ok(entries) = std::fs::read_dir("/proc/self/task")
    else
    {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            std::fs::read_to_string(
                entry
                    .path()
                    .join("comm"),
            )
            .is_ok_and(|comm| comm.trim() == target)
        })
        .count()
}

/// Verifies `DesyncEngine::new` with `confirm_block = true` spawns zero worker threads until needed.
#[cfg(target_os = "linux")]
#[test]
fn confirm_block_engine_spawns_no_worker_before_first_failure()
{
    let dir = clean_temp_dir("lazy-spawn");
    let auto_path = dir.join("auto.txt");
    let toml = format!(
        "[[profiles]]\nfilter_tcp = [\"443\"]\nhostlist_auto = \"{}\"\nhostlist_auto_confirm = true\n",
        auto_path.display()
    );
    let config = AppConfig::from_toml_str(&toml, None).expect("parse TOML");
    assert_eq!(count_process_threads_named("zapret-autoconfirm"), 0);

    let engine = DesyncEngine::new(&config).expect("construct engine");
    assert_eq!(
        count_process_threads_named("zapret-autoconfirm"),
        0,
        "AutoConfirmWorker must stay unspawned across pre-fork engine construction"
    );

    drop(engine);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies `probe_endpoint_for_dpi` restores blocking reads after non-blocking `connect` + `SO_MARK`.
#[test]
fn probe_endpoint_for_dpi_handles_delayed_server_reply_and_refused_port()
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
    let ok_port = listener
        .local_addr()
        .expect("local addr")
        .port();
    let handle = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept()
        {
            let mut buf = [0u8; 512];
            let _ = conn.read(&mut buf);
            thread::sleep(Duration::from_millis(25));
            let mut sh = [0u8; 64];
            sh[..11].copy_from_slice(&[0x16, 0x03, 0x03, 0x00, 59, 0x02, 0x00, 0x00, 55, 0x03, 0x03]);
            let _ = conn.write_all(&sh);
        }
    });

    let res = probe_endpoint_for_dpi(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ok_port,
        "ok.example",
        false,
        L7Proto::Tls,
        0x4000_0000,
        Duration::from_millis(300),
    );
    let _ = handle.join();
    assert_eq!(res, Some(false), "delayed ServerHello must return Some(false), not WouldBlock");

    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral");
    let closed_port = closed
        .local_addr()
        .expect("closed local addr")
        .port();
    drop(closed);
    assert_eq!(
        probe_endpoint_for_dpi(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            closed_port,
            "down.example",
            false,
            L7Proto::Tls,
            0x4000_0000,
            Duration::from_millis(150),
        ),
        None
    );
}
