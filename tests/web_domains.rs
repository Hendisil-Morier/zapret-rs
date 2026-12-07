//! Integration tests for Web UI `/api/domains` `Scanned Only` (`"list": "targeted"`) mutations.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use zapret_rs::config::AppConfig;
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

fn post_json(addr: SocketAddr, body: &str) -> (u16, String)
{
    let req = format!(
        "POST /api/domains HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dom-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    raw_http(addr, &req)
}

#[test]
fn web_api_domains_supports_scanned_mode_targeted_profile_add_and_safe_remove()
{
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zapret_web_dom_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    let cfg_path = dir.join("nfqws2.toml");
    let sock_path = dir.join("control.sock");
    fs::write(
        &cfg_path,
        "qnum = 200\nfwmark = 0x40000000\n\n[[profiles]]\nname = \"tls\"\nhostlist_domains = [\"youtube.com\"]\n\n[[profiles]]\nname = \"quic\"\nhostlist_domains = [\"twitch.tv\"]\n",
    )
    .expect("seed toml");

    let bind: SocketAddr = "127.0.0.1:0"
        .parse()
        .expect("bind");
    let (auth, _) = WebAuth::new(bind, Some("dom-tok".to_owned()), false).expect("auth");
    let mut handle = start_web_server(WebConfig {
        bind,
        auth,
        control_socket: Some(sock_path),
        config: Some(cfg_path.clone()),
        lua_dir: None,
    })
    .expect("start web");
    let addr = handle.addr();

    let (st_get, body_get) = raw_http(
        addr,
        "GET /api/domains HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dom-tok\r\n\r\n",
    );
    assert_eq!(st_get, 200);
    assert!(body_get.contains("\"mode\":\"scanned\""));
    assert!(body_get.contains("\"profile_targets\"") && body_get.contains("\"targeted_entries\""));

    // Add specifically to profile index 1 (`quic`).
    let add_body =
        "{\"domain\":\"discord.com\",\"action\":\"add\",\"list\":\"targeted\",\"profile_indices\":[1]}";
    let (st_add, out_add) = post_json(addr, add_body);
    assert_eq!(st_add, 200);
    assert!(out_add.contains("\"list\":\"targeted\"") && out_add.contains("discord.com"));
    let cfg = AppConfig::from_toml_file(&cfg_path).expect("reload");
    assert_eq!(
        cfg.profiles[0]
            .lists
            .hostlist_domains,
        vec!["youtube.com"]
    );
    assert_eq!(
        cfg.profiles[1]
            .lists
            .hostlist_domains,
        vec!["twitch.tv", "discord.com"]
    );

    // Removing the sole remaining domain from profile 0 triggers 400 catch-all guard cleanly.
    let guard_body = "{\"domain\":\"youtube.com\",\"action\":\"remove\",\"list\":\"targeted\"}";
    let (st_guard, out_guard) = post_json(addr, guard_body);
    assert_eq!(st_guard, 400);
    assert!(out_guard.contains("cannot remove last domain"));

    // Removing `discord.com` from profile 1 succeeds while `twitch.tv` remains.
    let rm_body = "{\"domain\":\"discord.com\",\"action\":\"remove\",\"list\":\"targeted\"}";
    let (st_rm, _) = post_json(addr, rm_body);
    assert_eq!(st_rm, 200);
    let cfg_after = AppConfig::from_toml_file(&cfg_path).expect("reload after rm");
    assert_eq!(
        cfg_after.profiles[1]
            .lists
            .hostlist_domains,
        vec!["twitch.tv"]
    );

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
