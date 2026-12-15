// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for sigmaos-domain-blocker (AAA pattern).

use sigmaos_domain_blocker::{BlockerError, Blocklist, BlocklistConfig, Category, Domain};
use std::path::PathBuf;

fn dom(s: &str) -> Domain {
    Domain::new(s).unwrap()
}

fn tmp_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sigmaos-blocker-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn domain_normalizes_case_and_whitespace() {
    // Arrange & Act
    let d = Domain::new("  EXAMPLE.COM  ").unwrap();

    // Assert
    assert_eq!(d.as_str(), "example.com");
}

#[test]
fn domain_rejects_hyphen_edges_and_bad_chars() {
    // Arrange & Act & Assert
    assert!(Domain::new("-bad.com").is_err());
    assert!(Domain::new("bad-.com").is_err());
    assert!(Domain::new("bad_domain.com").is_err());
    assert!(Domain::new("bad..com").is_err());
    assert!(Domain::new("").is_err());
}

#[test]
fn category_parse_known_and_custom() {
    // Arrange & Act & Assert
    assert_eq!(Category::parse("ADS"), Category::Ads);
    assert_eq!(Category::parse("malware"), Category::Malware);
    assert_eq!(Category::parse("social"), Category::Social);
    assert_eq!(Category::parse("Work"), Category::Custom("work".into()));
    assert_eq!(Category::Ads.to_string(), "ads");
    assert_eq!(Category::Custom("x".into()).to_string(), "custom:x");
}

#[test]
fn hosts_block_is_sorted_and_marked() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("zzz.example"), Category::Ads).unwrap();
    bl.add(dom("aaa.example"), Category::Ads).unwrap();

    // Act
    let block = bl.generate_hosts_block();

    // Assert
    let lines: Vec<&str> = block.lines().collect();
    assert_eq!(lines[0], "# BEGIN sigmaos-block");
    assert_eq!(lines[lines.len() - 1], "# END sigmaos-block");
    assert!(lines[1].contains("aaa.example"));
    assert!(lines[2].contains("zzz.example"));
    assert!(lines[1].starts_with("0.0.0.0 "));
}

#[test]
fn disabled_and_whitelisted_domains_are_excluded() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("keep.example"), Category::Ads).unwrap();
    bl.add(dom("drop.example"), Category::Ads).unwrap();
    bl.disable(&dom("drop.example")).unwrap();
    bl.add(dom("white.example"), Category::Ads).unwrap();
    bl.whitelist_add(dom("white.example"));

    // Act
    let block = bl.generate_hosts_block();

    // Assert
    assert!(block.contains("keep.example"));
    assert!(!block.contains("drop.example"));
    assert!(!block.contains("white.example"));
}

#[test]
fn custom_redirect_ip_and_markers_are_used() {
    // Arrange
    let mut bl = BlocklistConfig::new()
        .redirect_ip("127.0.0.1")
        .marker_start("# MY-START")
        .marker_end("# MY-END")
        .build();
    bl.add(dom("ad.example"), Category::Ads).unwrap();

    // Act
    let block = bl.generate_hosts_block();

    // Assert
    assert!(block.starts_with("# MY-START"));
    assert!(block.ends_with("# MY-END"));
    assert!(block.contains("127.0.0.1 ad.example"));
}

#[test]
fn apply_to_hosts_is_idempotent() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("ad.example"), Category::Ads).unwrap();
    let base = "127.0.0.1 localhost\n::1 localhost\n";

    // Act
    let once = bl.apply_to_hosts(base);
    let twice = bl.apply_to_hosts(&once);

    // Assert
    assert_eq!(once, twice);
    assert!(once.contains("127.0.0.1 localhost"));
    assert!(once.contains("0.0.0.0 ad.example"));
}

#[test]
fn remove_from_hosts_strips_only_managed_block() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("ad.example"), Category::Ads).unwrap();
    let applied = bl.apply_to_hosts("127.0.0.1 localhost\n");

    // Act
    let stripped = bl.remove_from_hosts(&applied);

    // Assert
    assert!(!stripped.contains("sigmaos-block"));
    assert!(!stripped.contains("ad.example"));
    assert!(stripped.contains("127.0.0.1 localhost"));
}

#[test]
fn parse_managed_domains_roundtrips() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("one.example"), Category::Ads).unwrap();
    bl.add(dom("two.example"), Category::Social).unwrap();
    let hosts = bl.apply_to_hosts("");

    // Act
    let found = bl.parse_managed_domains(&hosts);

    // Assert
    assert_eq!(found.len(), 2);
    assert!(found.contains(&dom("one.example")));
    assert!(found.contains(&dom("two.example")));
}

#[test]
fn add_to_whitelisted_domain_is_rejected() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.whitelist_add(dom("trusted.example"));

    // Act
    let err = bl.add(dom("trusted.example"), Category::Ads).unwrap_err();

    // Assert
    assert_eq!(
        err,
        BlockerError::DomainWhitelisted("trusted.example".into())
    );
}

#[test]
fn whitelist_add_auto_disables_existing_entry() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("later-white.example"), Category::Ads).unwrap();

    // Act
    bl.whitelist_add(dom("later-white.example"));
    let block = bl.generate_hosts_block();

    // Assert: whitelisted domain absent from generated block
    assert!(!block.contains("later-white.example"));
    assert!(bl.is_whitelisted(&dom("later-white.example")));
}

#[test]
fn toggle_flips_enabled_state() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("tog.example"), Category::Ads).unwrap();

    // Act
    let after_off = bl.toggle(&dom("tog.example")).unwrap();
    let after_on = bl.toggle(&dom("tog.example")).unwrap();

    // Assert
    assert!(!after_off);
    assert!(after_on);
}

#[test]
fn by_category_returns_sorted_entries() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("z-ads.example"), Category::Ads).unwrap();
    bl.add(dom("a-ads.example"), Category::Ads).unwrap();
    bl.add(dom("m.example"), Category::Malware).unwrap();

    // Act
    let ads = bl.by_category(&Category::Ads);

    // Assert: sorted by domain
    assert_eq!(ads[0].domain.as_str(), "a-ads.example");
    assert_eq!(ads[1].domain.as_str(), "z-ads.example");
    assert_eq!(bl.by_category(&Category::Social).len(), 0);
}

#[test]
fn save_and_load_roundtrip_preserves_state() {
    // Arrange
    let mut bl = Blocklist::new();
    bl.add(dom("persist.example"), Category::Ads).unwrap();
    bl.add(dom("white-persist.example"), Category::Ads).unwrap();
    bl.whitelist_add(dom("white-persist.example"));
    let path = tmp_path("blocklist.json");

    // Act
    bl.save_to(&path).unwrap();
    let loaded = Blocklist::load_from(&path).unwrap();

    // Assert
    assert_eq!(loaded.len(), 2);
    assert!(loaded.is_whitelisted(&dom("white-persist.example")));
    assert!(loaded.generate_hosts_block().contains("persist.example"));
    assert!(!loaded
        .generate_hosts_block()
        .contains("white-persist.example"));
}

#[test]
fn load_from_corrupt_json_is_io_error() {
    // Arrange
    let path = tmp_path("bad-blocklist.json");
    std::fs::write(&path, "{broken").unwrap();

    // Act
    let err = Blocklist::load_from(&path).unwrap_err();

    // Assert
    assert!(matches!(err, BlockerError::Io(_)));
}
