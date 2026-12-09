// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn a_checkpoint_signature_covers_every_field() {
    let (key, _) = composite::SigningKey::generate().unwrap();
    let public = key.public_key();
    let sig = sign(&key, 7, GENESIS, 1000).unwrap();
    assert!(verify(&public, 7, GENESIS, 1000, &sig));
    assert!(!verify(&public, 8, GENESIS, 1000, &sig));
    assert!(!verify(&public, 7, &"1".repeat(64), 1000, &sig));
    assert!(!verify(&public, 7, GENESIS, 1001, &sig));
    assert_eq!(key_id(&public).len(), 16);
}
