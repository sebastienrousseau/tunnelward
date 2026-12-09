// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use tunnelward_crypto::composite::SigningKey;

fn sealed(key: &SigningKey, version: u64, policy: &str) -> Vec<u8> {
    let bundle = Bundle {
        version,
        issued_ms: 0,
        publisher: "ops".into(),
        policy: policy.into(),
    };
    bundle::seal(&bundle, key).unwrap().into_bytes()
}

#[test]
fn only_a_newer_verified_bundle_with_a_valid_policy_is_taken() {
    let key = SigningKey::generate().unwrap().0;
    let public = key.public_key();
    let good = sealed(&key, 4, "default = \"deny\"\n");
    assert_eq!(accept(&good, &public, 3).unwrap().unwrap().0.version, 4);
    assert!(
        accept(&good, &public, 4).unwrap().is_none(),
        "the same version"
    );
    assert!(
        accept(&good, &public, 9).unwrap().is_none(),
        "an older one: no rollback by replay"
    );
    let other = SigningKey::generate().unwrap().0.public_key();
    assert!(accept(&good, &other, 0).is_err(), "another key");
    let bad = sealed(&key, 5, "default = \"maybe\"\n");
    assert!(
        accept(&bad, &public, 4).is_err(),
        "a policy a file would fail"
    );
}
