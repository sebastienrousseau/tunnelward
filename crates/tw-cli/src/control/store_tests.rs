// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tw-control-store-{name}-{}-{}",
        std::process::id(),
        tunnelward_audit::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn key_bytes() -> Vec<u8> {
    SigningKey::generate().unwrap().1
}

#[test]
fn versions_go_up_and_survive_a_restart() {
    let dir = dir("restart");
    let bytes = key_bytes();
    let store = Store::open(&dir, SigningKey::from_bytes(&bytes).unwrap()).unwrap();
    assert!(store.latest().is_none());
    store
        .publish("default = \"deny\"\n".into(), "ops-1")
        .unwrap();
    let second = store
        .publish("default = \"allow\"\n".into(), "ops-2")
        .unwrap();
    assert_eq!(second.version, 2);
    let again = Store::open(&dir, SigningKey::from_bytes(&bytes).unwrap()).unwrap();
    assert_eq!(again.history(), store.history());
    assert_eq!(again.latest().unwrap().0, 2);
    assert_eq!(again.policy(1).unwrap(), "default = \"deny\"\n");
    assert!(again.policy(9).is_err());
}

#[test]
fn a_bundle_changed_on_disk_or_signed_by_another_key_stops_the_store() {
    let dir = dir("tamper");
    let store = Store::open(&dir, SigningKey::generate().unwrap().0).unwrap();
    store
        .publish("default = \"deny\"\n".into(), "ops-1")
        .unwrap();
    let err = Store::open(&dir, SigningKey::generate().unwrap().0)
        .err()
        .unwrap();
    assert!(err.contains("does not verify"), "{err}");
    let bytes = key_bytes();
    let fresh = self::dir("renamed");
    let store = Store::open(&fresh, SigningKey::from_bytes(&bytes).unwrap()).unwrap();
    store
        .publish("default = \"deny\"\n".into(), "ops-1")
        .unwrap();
    std::fs::copy(fresh.join("bundles/1.json"), fresh.join("bundles/2.json")).unwrap();
    let err = Store::open(&fresh, SigningKey::from_bytes(&bytes).unwrap())
        .err()
        .unwrap();
    assert!(err.contains("holds version 1"), "{err}");
}
