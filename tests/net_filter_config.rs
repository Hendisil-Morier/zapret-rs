//! Integration tests for `filter_ssid`, `filter_iface`, `filter_gateway`, global network gates, and CLI flags.

/// `clap` CLI parser trait exercised directly on `--ssid-filter`, `--iface-filter`, and `--gateway-filter`.
use clap::Parser;

/// Configuration models, network filters, MAC helpers, CLI overrides, and errors under test.
use zapret_rs::config::{
    AppConfig, CliArgs, ConfigError, NetworkMatchInput, format_mac_address, parse_mac_address, resolve_config,
};

/// Verifies TOML parsing and exact matching for per-profile SSID, interface, and gateway MAC filters.
#[test]
fn profile_parses_and_matches_ssid_iface_and_gateway()
{
    let toml_body = r#"
[[profiles]]
name = "home-wifi"
filter_ssid = ["Home5G,CafeWiFi"]
filter_iface = ["wlan0"]
filter_gateway = ["AA-BB-CC-DD-EE-FF"]
hostlist_auto = "autohostlist.txt"

[[profiles]]
name = "non-office"
filter_ssid = ["CorpGuest"]
filter_ssid_neg = true
filter_gateway = ["~11:22:33:44:55:66"]
"#;

    let cfg = AppConfig::from_toml_str(toml_body, None).expect("network profiles parse");
    let home = &cfg.profiles[0];
    let non_office = &cfg.profiles[1];

    let home_mac = parse_mac_address("aa:bb:cc:dd:ee:ff").expect("valid mac");
    let corp_mac = parse_mac_address("11:22:33:44:55:66").expect("valid mac");
    let cafe_mac = parse_mac_address("02:00:00:00:00:01").expect("valid mac");

    assert!(home.has_network_filters());
    assert_eq!(
        home.network_section_key()
            .as_deref(),
        Some("ssid:Home5G")
    );
    assert_eq!(format_mac_address(home_mac), "aa:bb:cc:dd:ee:ff");

    // Matching Home5G + wlan0 + gateway MAC passes.
    assert!(home.matches_network(NetworkMatchInput {
        iface: Some("wlan0"),
        ssid: Some("Home5G"),
        gateway_mac: Some(home_mac),
    }));
    // Wrong SSID, wrong iface, wrong gateway, or missing SSID on wired Ethernet all reject.
    assert!(!home.matches_network(NetworkMatchInput {
        iface: Some("wlan0"),
        ssid: Some("OtherWifi"),
        gateway_mac: Some(home_mac),
    }));
    assert!(!home.matches_network(NetworkMatchInput {
        iface: Some("eth0"),
        ssid: Some("Home5G"),
        gateway_mac: Some(home_mac),
    }));
    assert!(!home.matches_network(NetworkMatchInput {
        iface: Some("wlan0"),
        ssid: None,
        gateway_mac: Some(home_mac),
    }));
    assert!(!home.matches_network(NetworkMatchInput {
        iface: Some("wlan0"),
        ssid: Some("Home5G"),
        gateway_mac: Some(cafe_mac),
    }));

    // Negated SSID filter rejects CorpGuest while permitting wired Ethernet (`ssid = None`) or other SSIDs.
    assert!(!non_office.matches_network(NetworkMatchInput {
        iface: Some("wlan0"),
        ssid: Some("CorpGuest"),
        gateway_mac: Some(cafe_mac),
    }));
    assert!(!non_office.matches_network(NetworkMatchInput {
        iface: Some("eth0"),
        ssid: None,
        gateway_mac: Some(corp_mac),
    }));
    assert!(non_office.matches_network(NetworkMatchInput {
        iface: Some("eth0"),
        ssid: None,
        gateway_mac: Some(cafe_mac),
    }));
    assert_eq!(non_office.network_section_key(), None);
}

/// Verifies top-level global network filters and `CliArgs` overrides work together cleanly.
#[test]
fn global_network_filters_and_cli_overrides_apply()
{
    let toml_body = r#"
ssid_filter = ["Home5G"]
iface_filter = ["wlan0"]
gateway_filter = ["aa:bb:cc:dd:ee:ff"]
"#;
    let cfg = AppConfig::from_toml_str(toml_body, None).expect("global filters parse");
    let home_mac = parse_mac_address("aa:bb:cc:dd:ee:ff").expect("valid mac");

    assert!(cfg.global_network_matches(NetworkMatchInput {
        iface: Some("wlan0"),
        ssid: Some("Home5G"),
        gateway_mac: Some(home_mac),
    }));
    assert!(!cfg.global_network_matches(NetworkMatchInput {
        iface: Some("eth0"),
        ssid: Some("Home5G"),
        gateway_mac: Some(home_mac),
    }));

    let cli = CliArgs::try_parse_from([
        "nfqws2",
        "--ssid-filter",
        "Home5G,Mobile",
        "--ssid-filter-neg",
        "--iface-filter",
        "~tun0",
        "--gateway-filter",
        "00:11:22:33:44:55",
    ])
    .expect("cli parses");
    let resolved = resolve_config(&cli).expect("cli config resolves");
    assert!(
        resolved
            .ssid_filter
            .neg
    );
    assert!(resolved.global_network_matches(NetworkMatchInput {
        iface: Some("eth0"),
        ssid: Some("Cafe"),
        gateway_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
    }));
    assert!(!resolved.global_network_matches(NetworkMatchInput {
        iface: Some("tun0"),
        ssid: Some("Cafe"),
        gateway_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
    }));
    assert!(!resolved.global_network_matches(NetworkMatchInput {
        iface: Some("eth0"),
        ssid: Some("Mobile"),
        gateway_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
    }));
}

/// Verifies invalid gateway MACs and malformed empty negation rules fail cleanly.
#[test]
fn invalid_network_filters_fail_with_typed_errors()
{
    let bad_mac = r#"
[[profiles]]
filter_gateway = ["not-a-mac"]
"#;
    assert!(matches!(AppConfig::from_toml_str(bad_mac, None), Err(ConfigError::InvalidNetworkFilter(_))));

    let bad_neg = r#"
[[profiles]]
filter_ssid = ["~"]
"#;
    assert!(matches!(AppConfig::from_toml_str(bad_neg, None), Err(ConfigError::InvalidNetworkFilter(_))));
}
