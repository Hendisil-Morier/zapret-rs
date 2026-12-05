//! Integration tests for `zapret-rs web` Config editor, Domain hostlist, and Scan routes.

/// Temporary directory creation and file verification.
use std::fs;
/// Raw loopback TCP HTTP helper without external HTTP client dependencies.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

/// Web server launcher and auth helpers under test.
use zapret_rs::tools::{WebAuth, WebConfig, start_web_server};

fn raw_http(addr: SocketAddr, req: &str) -> (u16, String)
{
    let mut s = TcpStream::connect(addr).expect("connect web");
    s.write_all(req.as_bytes())
        .expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out)
        .expect("read");
    let status = out
        .lines()
        .next()
        .and_then(|l| {
            l.split_whitespace()
                .nth(1)
        })
        .and_then(|c| {
            c.parse::<u16>()
                .ok()
        })
        .expect("status");
    (status, out)
}

/// Sends an authenticated JSON POST request to `addr` at `path`.
fn post_json_http(addr: SocketAddr, path: &str, body: &str) -> (u16, String)
{
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ops-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    raw_http(addr, &req)
}

/// Verifies GET/POST `/api/config` rejection of invalid TOML and persistence of valid TOML.
fn assert_web_config_api(addr: SocketAddr, cfg_path: &std::path::Path, initial_toml: &str)
{
    let (st_get, body_get) = raw_http(
        addr,
        "GET /api/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ops-token\r\n\r\n",
    );
    assert_eq!(st_get, 200);
    assert!(body_get.contains("\"valid\":true") && body_get.contains("\"profiles\":1"));

    let bad_body = serde_json::json!({ "toml": "unknown_field = 123\n", "apply": false }).to_string();
    assert_eq!(post_json_http(addr, "/api/config", &bad_body).0, 400);
    assert_eq!(fs::read_to_string(cfg_path).expect("read"), initial_toml);

    let valid_toml = "qnum = 201\nfwmark = 0x40000000\n";
    let ok_body = serde_json::json!({ "toml": valid_toml, "apply": false }).to_string();
    let (st_ok, out_ok) = post_json_http(addr, "/api/config", &ok_body);
    assert_eq!(st_ok, 200);
    assert!(out_ok.contains("\"ok\":true"));
    assert_eq!(fs::read_to_string(cfg_path).expect("read updated"), valid_toml);
}

/// Verifies `/api/domains` add/remove mutations, validation errors, and idle `/api/scan`.
fn assert_web_domains_api(addr: SocketAddr, cfg_path: &std::path::Path)
{
    let add_body = "{\"domain\":\"Bank.Example.com\",\"action\":\"add\",\"list\":\"exclude\"}";
    let (st_add, out_add) = post_json_http(addr, "/api/domains", add_body);
    assert_eq!(st_add, 400, "no profiles in valid_toml yet returns clear 400");
    assert!(out_add.contains("no [[profiles]]"));

    let with_prof = "qnum = 201\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"p1\"\n";
    let save_prof = serde_json::json!({ "toml": with_prof, "apply": false }).to_string();
    assert_eq!(post_json_http(addr, "/api/config", &save_prof).0, 200);

    let (st_ex, out_ex) = post_json_http(addr, "/api/domains", add_body);
    assert_eq!(st_ex, 200);
    assert!(out_ex.contains("bank.example.com"));
    assert!(
        fs::read_to_string(cfg_path)
            .expect("read")
            .contains("hostlist_exclude_domains")
    );

    let auto_off = "{\"domain\":\"blocked.test\",\"action\":\"add\",\"list\":\"auto\"}";
    assert_eq!(
        post_json_http(addr, "/api/domains", auto_off).0,
        400,
        "autohostlist edit refused when hostlist_auto unset"
    );

    let bad_dom = "{\"domain\":\"bad domain!!\",\"action\":\"add\",\"list\":\"exclude\"}";
    assert_eq!(post_json_http(addr, "/api/domains", bad_dom).0, 400);

    let rm_body = "{\"domain\":\"bank.example.com\",\"action\":\"remove\",\"list\":\"exclude\"}";
    assert_eq!(post_json_http(addr, "/api/domains", rm_body).0, 200);
    let (st_doms, out_doms) = raw_http(
        addr,
        "GET /api/domains HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ops-token\r\n\r\n",
    );
    assert_eq!(st_doms, 200);
    assert!(out_doms.contains("\"exclude_domains\":[]"));

    let (st_scan, out_scan) = raw_http(
        addr,
        "GET /api/scan HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ops-token\r\n\r\n",
    );
    assert_eq!(st_scan, 200);
    assert!(out_scan.contains("\"status\":\"idle\""));
}

#[test]
fn config_editor_rejects_invalid_toml_writes_valid_and_manages_domains()
{
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_web_ops_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    let cfg_path = dir.join("nfqws2.toml");
    let initial_toml = "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"inline_doms\"\nhostlist_domains = [\"example.com\"]\n";
    fs::write(&cfg_path, initial_toml).expect("write initial toml");

    let bind: SocketAddr = "127.0.0.1:0"
        .parse()
        .expect("loopback");
    let (auth, _) = WebAuth::new(bind, Some("ops-token".to_owned()), false).expect("auth");
    let mut web = start_web_server(WebConfig {
        bind,
        auth,
        control_socket: Some(dir.join("missing.sock")),
        config: Some(cfg_path.clone()),
        lua_dir: None,
    })
    .expect("start web");
    let addr = web.addr();

    assert_web_config_api(addr, &cfg_path, initial_toml);
    assert_web_domains_api(addr, &cfg_path);

    web.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn config_apply_pushes_reload_config_to_attached_daemon()
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};
    use zapret_rs::control::{
        ControlCommand, ControlServer, ControlServerConfig, DaemonStatusMeta, TelemetryHub,
    };
    use zapret_rs::telemetry::PacketCounters;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_web_apply_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    let sock = dir.join("control.sock");
    let cfg_path = dir.join("nfqws2.toml");

    let hub = TelemetryHub::new(
        Arc::new(PacketCounters::default()),
        DaemonStatusMeta {
            version: "1.4.2".to_owned(),
            pid: std::process::id(),
            qnum: 200,
            fwmark: 0x4000_0000,
            intercept: true,
            profile_names: vec![],
            config_path: None,
        },
        20,
    );
    let ctl = ControlServer::start(ControlServerConfig::new(sock.clone(), "1.4.2"), Arc::clone(&hub))
        .expect("start ctl");

    let stop_loop = Arc::new(AtomicBool::new(false));
    let seen_reload = Arc::new(AtomicBool::new(false));
    let (s_flag, r_flag, h_loop) = (Arc::clone(&stop_loop), Arc::clone(&seen_reload), Arc::clone(&hub));
    let t = thread::spawn(move || {
        while !s_flag.load(Ordering::Acquire)
        {
            while let Some(cmd) = h_loop.try_recv_command()
            {
                if let ControlCommand::ReloadConfig { reply, .. } = cmd
                {
                    r_flag.store(true, Ordering::Release);
                    let _ = reply.send(Ok("applied 1 profile(s)".to_owned()));
                }
            }
            thread::sleep(Duration::from_millis(15));
        }
    });

    let bind: SocketAddr = "127.0.0.1:0"
        .parse()
        .expect("loopback");
    let (auth, _) = WebAuth::new(bind, Some("apply-tok".to_owned()), false).expect("auth");
    let mut web = start_web_server(WebConfig {
        bind,
        auth,
        control_socket: Some(sock),
        config: Some(cfg_path),
        lua_dir: None,
    })
    .expect("start web");
    let addr = web.addr();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop
    {
        let (_, body) = raw_http(
            addr,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer apply-tok\r\n\r\n",
        );
        if body.contains("\"connected\":true")
        {
            break;
        }
        assert!(Instant::now() < deadline, "daemon did not attach in time");
        thread::sleep(Duration::from_millis(25));
    }

    let apply_body = serde_json::json!({
        "toml": "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"p1\"\n",
        "apply": true
    })
    .to_string();
    let req = format!(
        "POST /api/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer apply-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{apply_body}",
        apply_body.len()
    );
    let (st, out) = raw_http(addr, &req);
    assert_eq!(st, 200);
    assert!(out.contains("applied 1 profile(s)"));
    assert!(seen_reload.load(Ordering::Acquire));

    stop_loop.store(true, Ordering::Release);
    web.shutdown();
    ctl.shutdown();
    let _ = t.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_upload_blocks_path_traversal_and_external_file_disclosure()
{
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_web_confine_{}_{nanos}", std::process::id()));
    let outside = std::env::temp_dir().join(format!("zapret_outside_{}_{nanos}.txt", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(&outside, "secret-data").expect("write outside");
    let cfg_path = dir.join("nfqws2.toml");
    let baseline = "qnum = 200\nfwmark = 0x40000000\n";
    fs::write(&cfg_path, baseline).expect("write baseline");

    let bind: SocketAddr = "127.0.0.1:0"
        .parse()
        .expect("loopback");
    let (auth, _) = WebAuth::new(bind, Some("confine-tok".to_owned()), false).expect("auth");
    let mut web = start_web_server(WebConfig {
        bind,
        auth,
        control_socket: Some(dir.join("missing.sock")),
        config: Some(cfg_path.clone()),
        lua_dir: None,
    })
    .expect("start web");
    let addr = web.addr();

    let evil_toml_cases = [
        format!("blobs = {{ secret = {{ file = \"{}\" }} }}\n", outside.display()),
        "lua_init = [{ inline = \"os.getenv('HOME')\" }]\n".to_owned(),
        format!("[[profiles]]\nhostlist = [\"{}\"]\n", outside.display()),
        "[[profiles]]\nhostlist_auto = \"../escape.txt\"\n".to_owned(),
        format!("hostlist_auto_debug = \"{}\"\n", outside.display()),
    ];
    for evil in evil_toml_cases
    {
        let body = serde_json::json!({ "toml": evil, "apply": false }).to_string();
        let req = format!(
            "POST /api/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer confine-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (st, _) = raw_http(addr, &req);
        assert_eq!(st, 400, "escaped TOML must be rejected: {evil}");
    }
    assert_eq!(fs::read_to_string(&cfg_path).expect("baseline intact"), baseline);

    web.shutdown();
    let _ = fs::remove_file(&outside);
    let _ = fs::remove_dir_all(&dir);
}

/// Verifies `WebScanJob` stop/shutdown lifecycle and `/api/scan/stop` route under server shutdown.
#[test]
fn web_scan_job_stop_and_shutdown_complete_cleanly()
{
    use zapret_rs::tools::web::scan_job::WebScanJob;

    let job = WebScanJob::default();
    assert_eq!(
        job.snapshot()
            .status,
        "idle"
    );
    assert!(!job.stop());
    job.shutdown();
    drop(job);

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_web_scan_stop_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    let bind: SocketAddr = "127.0.0.1:0"
        .parse()
        .expect("loopback");
    let (auth, _) = WebAuth::new(bind, Some("ops-token".to_owned()), false).expect("auth");
    let mut web = start_web_server(WebConfig {
        bind,
        auth,
        control_socket: Some(dir.join("missing.sock")),
        config: None,
        lua_dir: None,
    })
    .expect("start web");

    let (st_stop, body_stop) = post_json_http(web.addr(), "/api/scan/stop", "{}");
    assert_eq!(st_stop, 200);
    assert!(body_stop.contains("\"stopped\":false"), "idle stop must report false: {body_stop}");

    web.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/// Verifies domain writes surface attached reload errors as `502` and concurrent writes stay serialized.
#[cfg(unix)]
#[test]
fn web_domain_mutation_surfaces_reload_failure_and_serializes_concurrent_writes()
{
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};
    use zapret_rs::config::AppConfig;
    use zapret_rs::control::{
        ControlCommand, ControlServer, ControlServerConfig, DaemonStatusMeta, TelemetryHub,
    };
    use zapret_rs::telemetry::PacketCounters;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_web_serial_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let sock = dir.join("control.sock");
    let cfg_path = dir.join("nfqws2.toml");
    fs::write(&cfg_path, "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"p1\"\n")
        .expect("write cfg");

    let hub = TelemetryHub::new(
        Arc::new(PacketCounters::default()),
        DaemonStatusMeta {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
            qnum: 200,
            fwmark: 0x4000_0000,
            intercept: true,
            profile_names: vec![],
            config_path: None,
        },
        20,
    );
    let ctl = ControlServer::start(
        ControlServerConfig::new(sock.clone(), env!("CARGO_PKG_VERSION")),
        Arc::clone(&hub),
    )
    .expect("start ctl");

    let stop_loop = Arc::new(AtomicBool::new(false));
    let fail_reload = Arc::new(AtomicBool::new(true));
    let s_bg = Arc::clone(&stop_loop);
    let f_bg = Arc::clone(&fail_reload);
    let h_bg = Arc::clone(&hub);
    let loop_thread = thread::spawn(move || {
        while !s_bg.load(Ordering::Acquire)
        {
            while let Some(cmd) = h_bg.try_recv_command()
            {
                if let ControlCommand::ReloadConfig { reply, .. } = cmd
                {
                    if f_bg.load(Ordering::Acquire)
                    {
                        let _ = reply.send(Err("mock daemon rejected reload".to_owned()));
                    }
                    else
                    {
                        let _ = reply.send(Ok("ok".to_owned()));
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let bind: SocketAddr = "127.0.0.1:0"
        .parse()
        .expect("loopback");
    let (auth, _) = WebAuth::new(bind, Some("ops-token".to_owned()), false).expect("auth");
    let mut web = start_web_server(WebConfig {
        bind,
        auth,
        control_socket: Some(sock),
        config: Some(cfg_path.clone()),
        lua_dir: None,
    })
    .expect("start web");
    let addr = web.addr();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop
    {
        let (_, body) = raw_http(
            addr,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ops-token\r\n\r\n",
        );
        if body.contains("\"connected\":true")
        {
            break;
        }
        assert!(Instant::now() < deadline, "daemon did not attach in time");
        thread::sleep(Duration::from_millis(15));
    }

    // Attached daemon reload error must surface as HTTP 502 with explicit detail.
    let (st_err, body_err) = post_json_http(
        addr,
        "/api/domains",
        "{\"domain\":\"fail.example\",\"action\":\"add\",\"list\":\"exclude\"}",
    );
    assert_eq!(st_err, 502, "expected 502 on daemon reload rejection: {body_err}");
    assert!(body_err.contains("mock daemon rejected reload"), "missing reload detail: {body_err}");

    // Concurrent `/api/config` and `/api/domains` requests serialize without corrupting `nfqws2.toml`.
    fail_reload.store(false, Ordering::Release);
    let mut workers = Vec::new();
    for idx in 0..6u8
    {
        workers.push(thread::spawn(move || {
            if idx % 2 == 0
            {
                let payload =
                    format!("{{\"domain\":\"w{idx}.example\",\"action\":\"add\",\"list\":\"exclude\"}}");
                let (st, _) = post_json_http(addr, "/api/domains", &payload);
                assert_eq!(st, 200);
            }
            else
            {
                let toml = "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"p1\"\n";
                let body = serde_json::json!({ "toml": toml, "apply": true }).to_string();
                let (st, _) = post_json_http(addr, "/api/config", &body);
                assert_eq!(st, 200);
            }
        }));
    }
    for w in workers
    {
        w.join()
            .expect("worker joined");
    }

    let final_toml = fs::read_to_string(&cfg_path).expect("read final config");
    AppConfig::from_toml_str(&final_toml, Some(&dir)).expect("serialized writes preserve valid TOML");

    stop_loop.store(true, Ordering::Release);
    web.shutdown();
    ctl.shutdown();
    let _ = loop_thread.join();
    let _ = fs::remove_dir_all(&dir);
}
