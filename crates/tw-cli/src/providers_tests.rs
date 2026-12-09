// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

const PAGE: &str = "## Inbound IP addresses\n\n### IPv4\n\n`160.79.104.0/23`\n\n\
    ## Outbound IP addresses\n\nThese are used for outbound requests.\n\n### IPv4\n\n\
    `160.79.104.0/21`\n\n`153.61.208.0/20`\n\n### Phased out IP addresses\n\n`34.162.46.92/32`\n";

#[test]
fn the_anthropic_page_yields_its_outbound_ranges_only() {
    assert_eq!(
        anthropic_outbound(PAGE),
        ["160.79.104.0/21", "153.61.208.0/20"]
    );
    assert_eq!(anthropic_outbound("no such section"), Vec::<String>::new());
}

#[test]
fn prefix_lists_yield_v4_and_v6_and_reject_junk() {
    let json = br#"{"creationTime":"x","prefixes":[{"ipv4Prefix":"192.0.2.0/28"},{"ipv6Prefix":"2001:db8::/32"}]}"#;
    assert_eq!(
        prefixes(json),
        Some(vec!["192.0.2.0/28".into(), "2001:db8::/32".into()])
    );
    assert_eq!(prefixes(br#"{"prefixes":[{"ipv4Prefix":"nope"}]}"#), None);
    assert_eq!(
        ranges(Format::Prefixes, br#"{"prefixes":[]}"#),
        None,
        "empty fails"
    );
}

#[test]
fn hex_round_trips() {
    assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
    assert_eq!(unhex("00ab10"), Some(vec![0, 0xab, 0x10]));
    assert_eq!(unhex("0g"), None);
    assert_eq!(unhex("abc"), None);
}

/// Writes a snapshot at `version` into `dir` and signs it with `key`.
fn publish(dir: &Path, key: &Path, version: u64) -> Result<(), String> {
    let snap = dir.join("providers.json");
    let json = format!(r#"{{"version":{version},"providers":[]}}"#);
    std::fs::write(&snap, json).map_err(|e| e.to_string())?;
    sign(key, &snap).map(drop)
}

/// A fresh directory with a key and a signed v1 snapshot, loaded
/// and set to be looked at every 20 ms.
fn setup(dir: &Path) -> Result<(PathBuf, Loaded), String> {
    let _fresh = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let key = dir.join("signing.key");
    let public = keygen(&key)?;
    publish(dir, &key, 1)?;
    let section = Section {
        snapshot: Some(PathBuf::from("providers.json")),
        keys: Vec::new(),
        key_files: vec![public],
        reload_secs: Some(1),
        on_invalid: None,
        ca: None,
        signers: Vec::new(),
        routes: Vec::new(),
    };
    let mut problems = Vec::new();
    let checked = check(dir, &section, &mut problems).ok_or(problems.join("; "))?;
    let mut loaded = checked.snapshot.ok_or("no snapshot loaded")?;
    loaded.every = std::time::Duration::from_millis(20);
    Ok((key, loaded))
}

#[tokio::test]
async fn a_newer_snapshot_is_picked_up_and_a_rollback_is_not() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("tw-providers-{}", std::process::id()));
    let (key, loaded) = setup(&dir)?;
    let providers = loaded.providers.clone();
    let task = tokio::spawn(keep_fresh(loaded));
    let settle = || tokio::time::sleep(std::time::Duration::from_millis(1100));
    settle().await; // a new modification time on every file system
    publish(&dir, &key, 2)?;
    settle().await;
    assert_eq!(providers.version(), Some(2), "picked up");
    publish(&dir, &key, 1)?;
    settle().await;
    assert_eq!(providers.version(), Some(2), "a rollback is refused");
    task.abort();
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())
}

#[test]
fn rfc_3339_times() {
    assert_eq!(
        humantime(UNIX_EPOCH + std::time::Duration::from_secs(1_794_000_000)),
        "2026-11-06T21:20:00Z"
    );
}
