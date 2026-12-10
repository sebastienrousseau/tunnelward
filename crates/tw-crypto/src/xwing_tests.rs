// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn a_key_round_trips_and_decapsulates_what_was_encapsulated() {
    let key = PrivateKeyXWing::generate().unwrap();
    assert_eq!(key.public_key().len(), PUBLIC_KEY_LEN);
    let (ss, ct) = encapsulate(key.public_key()).unwrap();
    assert_eq!(ct.len(), CIPHERTEXT_LEN);
    assert_eq!(key.decapsulate(&ct).unwrap(), ss);
    let again = PrivateKeyXWing::from_bytes(&key.to_bytes().unwrap()).unwrap();
    assert_eq!(again.public_key(), key.public_key());
    assert_eq!(again.decapsulate(&ct).unwrap(), ss);
    let mut tampered = ct.clone();
    tampered[0] ^= 1;
    assert_ne!(
        key.decapsulate(&tampered).unwrap(),
        ss,
        "implicit rejection"
    );
}

#[test]
fn malformed_public_keys_and_ciphertexts_are_refused() {
    let key = PrivateKeyXWing::generate().unwrap();
    let mut over_q = key.public_key().to_vec();
    over_q[0] = 0xff;
    over_q[1] |= 0x0f; // first coefficient 0xfff, above q
    assert_eq!(encapsulate(&over_q).unwrap_err(), HpkeError::Key);
    assert_eq!(
        encapsulate(&key.public_key()[1..]).unwrap_err(),
        HpkeError::Key
    );
    assert_eq!(key.decapsulate(&[0u8; 10]).unwrap_err(), HpkeError::Key);
    assert!(PrivateKeyXWing::from_bytes(&[0u8; 10]).is_err());
    let mut corrupt = key.to_bytes().unwrap();
    corrupt[1152] ^= 1; // the public key inside no longer matches H(ek)
    assert_eq!(
        PrivateKeyXWing::from_bytes(&corrupt).unwrap_err(),
        HpkeError::Key
    );
}
