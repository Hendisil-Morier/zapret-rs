//! Tests for DomainManagerMode detection, profile targeting, and hostlist_domains TOML mutations.

use zapret_rs::config::AppConfig;
use zapret_rs::tools::{
    DomainManagerMode, detect_domain_manager_mode, extract_profile_targets, extract_targeted_domains,
    mutate_profile_domains_toml,
};

#[test]
fn detects_domain_manager_mode_across_auto_scanned_catch_all_and_mixed()
{
    let auto_cfg = AppConfig::from_toml_str(
        "[[profiles]]\nname = \"auto\"\nhostlist_auto = \"autohostlist.txt\"\nhostlist_domains = [\"yt.com\"]\n",
        None,
    )
    .expect("auto+mixed cfg");
    assert_eq!(detect_domain_manager_mode(&auto_cfg), DomainManagerMode::AutoHostlist);

    let scanned_cfg = AppConfig::from_toml_str(
        "[[profiles]]\nname = \"yt-tls\"\nhostlist_domains = [\"youtube.com\"]\n",
        None,
    )
    .expect("scanned cfg");
    assert_eq!(detect_domain_manager_mode(&scanned_cfg), DomainManagerMode::ScannedOnly);

    let catchall_cfg =
        AppConfig::from_toml_str("[[profiles]]\nname = \"all\"\nfilter_l7 = [\"tls\"]\n", None)
            .expect("catchall cfg");
    assert_eq!(detect_domain_manager_mode(&catchall_cfg), DomainManagerMode::CatchAll);
    assert_eq!(detect_domain_manager_mode(&AppConfig::default()), DomainManagerMode::Unconfigured);
}

#[test]
fn extracts_targets_and_badges_across_multiple_profiles_skipping_disabled()
{
    let cfg = AppConfig::from_toml_str(
        r#"
[[profiles]]
name = "disabled"
skip = true
hostlist_domains = ["ignored.com"]

[[profiles]]
name = "tls-main"
filter_tcp = ["443"]
filter_l7 = ["tls"]
hostlist_domains = ["YouTube.com", "discord.com"]

[[profiles]]
name = "quic-main"
filter_udp = ["443"]
filter_l7 = ["quic"]
hostlist_domains = ["youtube.com"]
"#,
        None,
    )
    .expect("parse multi");

    let targets = extract_profile_targets(&cfg);
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].index, 0);
    assert_eq!(targets[0].label, "tls-main");
    assert_eq!(targets[0].proto_summary, "tcp:443 tls");
    assert_eq!(targets[0].domain_count, 2);
    assert_eq!(targets[1].index, 1);
    assert_eq!(targets[1].proto_summary, "udp:443 quic");
    assert_eq!(targets[1].domain_count, 1);

    let entries = extract_targeted_domains(&cfg);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].domain, "discord.com");
    assert_eq!(entries[0].profile_labels, vec!["tls-main".to_owned()]);
    assert_eq!(entries[1].domain, "youtube.com");
    assert_eq!(entries[1].profile_indices, vec![0, 1]);
    assert_eq!(entries[1].profile_badge(), "tls-main, quic-main");
}

#[test]
fn mutate_profile_domains_supports_skip_safe_targeting_dedup_and_last_domain_guard()
{
    let raw = r#"
[[profiles]]
name = "skipped"
skip = true
hostlist_domains = ["skip.org"]

[[profiles]]
name = "tcp-only"
hostlist_domains = ["youtube.com"]

[[profiles]]
name = "udp-only"
hostlist_domains = ["discord.com", "twitch.tv"]
"#;

    // Invalid inputs and empty selection are rejected cleanly.
    assert!(mutate_profile_domains_toml(raw, "1.2.3.4", &[0], true, None).is_err());
    assert!(mutate_profile_domains_toml(raw, "new.org", &[], true, None).is_err());

    // Add to active profile index #0 only (skipping `skip = true` profile seamlessly).
    let added = mutate_profile_domains_toml(raw, "https://Example.ORG/path", &[0], true, None)
        .expect("add normalized");
    let cfg = AppConfig::from_toml_str(&added, None).expect("valid after add");
    assert_eq!(
        cfg.profiles[0]
            .lists
            .hostlist_domains,
        vec!["youtube.com", "example.org"]
    );
    assert_eq!(
        cfg.profiles[1]
            .lists
            .hostlist_domains,
        vec!["discord.com", "twitch.tv"]
    );

    // Duplicate add (different case) does not duplicate entries.
    let deduped = mutate_profile_domains_toml(&added, "EXAMPLE.ORG", &[0], true, None).expect("dedup");
    let cfg_dedup = AppConfig::from_toml_str(&deduped, None).expect("valid after dedup");
    assert_eq!(
        cfg_dedup.profiles[0]
            .lists
            .hostlist_domains,
        vec!["youtube.com", "example.org"]
    );

    // Removing one domain when another remains succeeds cleanly.
    let removed_one = mutate_profile_domains_toml(&deduped, "youtube.com", &[], false, None).expect("rm");
    let cfg_rm = AppConfig::from_toml_str(&removed_one, None).expect("valid after rm");
    assert_eq!(
        cfg_rm.profiles[0]
            .lists
            .hostlist_domains,
        vec!["example.org"]
    );

    // Removing the LAST domain from `tcp-only` (which lacks other lists) is refused to avoid catch-all.
    let guard_err = mutate_profile_domains_toml(&removed_one, "example.org", &[], false, None)
        .expect_err("must block emptying profile into catch-all");
    assert!(guard_err.contains("cannot remove last domain"));

    // A profile with `hostlist_auto` alongside `hostlist_domains` may safely remove its last inline domain.
    let with_auto =
        "[[profiles]]\nname = \"hybrid\"\nhostlist_auto = \"auto.txt\"\nhostlist_domains = [\"only.com\"]\n";
    let cleared = mutate_profile_domains_toml(with_auto, "only.com", &[], false, None).expect("allowed");
    let cfg_cleared = AppConfig::from_toml_str(&cleared, None).expect("valid");
    assert!(
        cfg_cleared.profiles[0]
            .lists
            .hostlist_domains
            .is_empty()
    );
}
