//! Unit and CLI tests for OS DNS/DoH preset parsing, platform parser helpers, and `dns` multicall routing.

/// DNS preset, parser helpers, and multicall router under test.
use zapret_rs::tools::dns::{
    DnsPreset, build_windows_doh_args, parse_linux_default_iface, parse_resolv_conf_servers,
    parse_windows_connected_interfaces, parse_windows_doh_servers,
};
use zapret_rs::tools::{MulticallApplet, resolve_multicall};

/// Asserts `DnsPreset` cycling order, CLI round-trips, and DoH template invariants.
fn assert_dns_preset_cycle()
{
    let mut p = DnsPreset::Cloudflare;
    for expected in DnsPreset::ALL
    {
        assert_eq!(p, expected);
        assert_eq!(DnsPreset::from_name(p.cli_name()), Some(p));
        if p == DnsPreset::Auto
        {
            assert!(
                p.ipv4_servers()
                    .is_none()
                    && p.doh_template()
                        .is_none()
            );
        }
        else
        {
            assert!(
                p.ipv4_servers()
                    .is_some()
                    && p.doh_template()
                        .is_some_and(|t| t.starts_with("https://"))
            );
        }
        p = p.next();
    }
    assert_eq!(p, DnsPreset::Cloudflare);
}

#[test]
fn dns_presets_parse_cycle_and_expose_doh_templates()
{
    for (name, expected) in [
        ("cloudflare", Some(DnsPreset::Cloudflare)),
        ("1.1.1.1", Some(DnsPreset::Cloudflare)),
        ("Google", Some(DnsPreset::Google)),
        ("quad9", Some(DnsPreset::Quad9)),
        ("adguard", Some(DnsPreset::AdGuard)),
        ("auto", Some(DnsPreset::Auto)),
        ("dhcp", Some(DnsPreset::Auto)),
        ("unknown", None),
    ]
    {
        assert_eq!(DnsPreset::from_name(name), expected);
    }

    assert_dns_preset_cycle();
}

#[test]
fn dns_platform_parsers_extract_interfaces_and_servers()
{
    let route = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
    assert_eq!(parse_linux_default_iface(route).as_deref(), Some("wlan0"));

    let resolv = "# comment\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nsearch lan\n";
    assert_eq!(parse_resolv_conf_servers(resolv), vec!["1.1.1.1", "8.8.8.8"]);

    let netsh = "\
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Disconnected   Dedicated        Ethernet
Enabled        Connected      Dedicated        Wi-Fi
Enabled        Connected      Dedicated        Ethernet 2
";
    assert_eq!(parse_windows_connected_interfaces(netsh), vec!["Wi-Fi", "Ethernet 2"]);

    let netsh_doh = "\
Encryption settings for 9.9.9.9
----------------------------------------------------------------------
DNS-over-HTTPS template     : https://dns.quad9.net/dns-query
Auto-upgrade                : no
UDP-fallback                : no

Encryption settings for 2606:4700:4700::1111
----------------------------------------------------------------------
DNS-over-HTTPS template     : https://cloudflare-dns.com/dns-query
Auto-upgrade                : yes
UDP-fallback                : no

Encryption settings for 1.1.1.1
----------------------------------------------------------------------
DNS-over-HTTPS template     : https://cloudflare-dns.com/dns-query
Auto-upgrade                : yes
UDP-fallback                : no
";
    assert_eq!(parse_windows_doh_servers(netsh_doh, &["1.1.1.1".to_owned()]).as_deref(), Some("DoH"));
    assert_eq!(
        parse_windows_doh_servers(netsh_doh, &["2606:4700:4700::1111".to_owned()]).as_deref(),
        Some("DoH")
    );
    assert_eq!(parse_windows_doh_servers(netsh_doh, &["9.9.9.9".to_owned()]), None);
    assert_eq!(parse_windows_doh_servers(netsh_doh, &["8.8.8.8".to_owned()]), None);
}

#[test]
fn windows_doh_registration_enables_udp_fallback()
{
    for action in ["add", "set"]
    {
        let args = build_windows_doh_args(action, "8.8.8.8", "https://dns.google/dns-query");
        assert_eq!(
            args,
            [
                "dns",
                action,
                "encryption",
                "server=8.8.8.8",
                "dohtemplate=https://dns.google/dns-query",
                "autoupgrade=yes",
                "udpfallback=yes",
            ]
        );
    }

    let doh_with_fallback = "\
Encryption settings for 8.8.8.8
----------------------------------------------------------------------
DNS-over-HTTPS template     : https://dns.google/dns-query
Auto-upgrade                : yes
UDP-fallback                : yes
";
    assert_eq!(parse_windows_doh_servers(doh_with_fallback, &["8.8.8.8".to_owned()]).as_deref(), Some("DoH"));
}

#[test]
fn multicall_routes_dns_subcommand()
{
    let (applet, args) = resolve_multicall(["zapret-rs", "dns", "status"]);
    assert_eq!(applet, MulticallApplet::Dns);
    assert_eq!(args.len(), 2);
    assert_eq!(args[1], "status");
}

#[test]
fn dns_toml_catalog_loads_embedded_and_supports_partial_user_overlay()
{
    use std::fs;
    use zapret_rs::tools::{DEFAULT_DNS_TOML, DnsCatalog};

    let embedded = DnsCatalog::parse_str(DEFAULT_DNS_TOML).expect("config/dns.toml must parse cleanly");
    assert_eq!(
        embedded
            .entries()
            .len(),
        4
    );
    assert_eq!(
        embedded
            .find("cf")
            .map(|e| e
                .id
                .as_str()),
        Some("cloudflare")
    );

    let dir = std::env::temp_dir().join(format!("zapret-rs-dns-overlay-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let custom_path = dir.join("dns.toml");
    fs::write(
        &custom_path,
        "\
[presets.cloudflare]
label = \"Cloudflare Family (Malware)\"
ipv4 = [\"1.1.1.2\", \"1.0.0.2\"]

[presets.nextdns]
label = \"NextDNS\"
aliases = [\"next\"]
ipv4 = [\"45.90.28.0\", \"45.90.30.0\"]
doh = \"https://dns.nextdns.io\"
",
    )
    .expect("write custom dns.toml");

    let (merged, warn) = DnsCatalog::load_with_override(Some(&custom_path));
    assert!(warn.is_none(), "unexpected overlay warning: {warn:?}");
    let cf = merged
        .get("cloudflare")
        .expect("cloudflare present");
    assert_eq!(cf.label, "Cloudflare Family (Malware)");
    assert_eq!(cf.ipv4_servers(), ("1.1.1.2", "1.0.0.2"));
    assert_eq!(cf.doh_template(), Some("https://cloudflare-dns.com/dns-query"));

    let next = merged
        .find("NEXT")
        .expect("custom entry resolves via alias");
    assert_eq!(next.id, "nextdns");
    assert_eq!(next.ipv6_servers(), None);

    fs::write(&custom_path, "[presets.bad]\nipv4 = [\"not-an-ip\", \"1.1.1.1\"]\n").expect("write bad dns");
    let (fallback, warn_bad) = DnsCatalog::load_with_override(Some(&custom_path));
    assert!(warn_bad.is_some());
    assert_eq!(fallback, embedded);

    let _ = fs::remove_dir_all(&dir);
}
