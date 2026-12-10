// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tw-cli-audit-{name}-{}-{}",
        std::process::id(),
        tunnelward_audit::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn keygen_then_check_then_verify() {
    let dir = dir("keys");
    let key = dir.join("audit.key");
    let (public, pseudonym) = keygen(&key).unwrap();
    assert!(public.exists() && pseudonym.exists());
    assert!(keygen(&key).is_err(), "never over existing files");
    let toml = "path = \"audit.jsonl\"\nkey = \"audit.key\"\nreceipts = true\n";
    let section: Section = toml::from_str(toml).unwrap();
    let mut problems = Problems::new();
    let checked = check(&dir, &section, &mut problems).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    assert!(!dir.join("audit.jsonl").exists(), "checking writes nothing");
    let sink = checked.open().unwrap();
    sink.close();
    let report = verify_log(&dir.join("audit.jsonl"), &[public]).unwrap();
    assert!(report.contains("0 entries"), "{report}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn previous_keys_are_read_and_checked() {
    let dir = dir("previous");
    let (old, _) = keygen(&dir.join("old.key")).unwrap();
    keygen(&dir.join("audit.key")).unwrap();
    let toml = "path = \"a\"\nkey = \"audit.key\"\nprevious_keys = [\"old.key.pub\"]\n";
    let section: Section = toml::from_str(toml).unwrap();
    let mut problems = Problems::new();
    let checked = check(&dir, &section, &mut problems).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    let want = public_keys(&[old]).unwrap();
    assert_eq!(checked.settings.previous_keys, want);
    let toml = "path = \"a\"\nkey = \"audit.key\"\nprevious_keys = [\"gone.pub\"]\n";
    let section: Section = toml::from_str(toml).unwrap();
    assert!(check(&dir, &section, &mut problems).is_none());
    assert!(problems[0].contains("previous_keys"), "{problems:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bad_sections_are_listed() {
    let dir = dir("bad");
    let toml = "path = \"a\"\nkey = \"missing.key\"\nraw_days = 31\n";
    let section: Section = toml::from_str(toml).unwrap();
    let mut problems = Problems::new();
    assert!(check(&dir, &section, &mut problems).is_none());
    assert_eq!(problems.len(), 3, "{problems:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
