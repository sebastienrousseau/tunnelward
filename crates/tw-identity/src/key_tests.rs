// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::x509::{bits, oid, seq, tlv};

/// A certificate shell whose key is `spki`, with or without a version.
fn cert(spki: &[u8], versioned: bool) -> Vec<u8> {
    let name = seq(&[]);
    let mut tbs = Vec::new();
    if versioned {
        tbs.extend(tlv(VERSION, &tlv(INTEGER, &[2])));
    }
    for part in [
        &tlv(INTEGER, &[1])[..],
        &seq(&[]),
        &name,
        &seq(&[]),
        &name,
        spki,
    ] {
        tbs.extend_from_slice(part);
    }
    seq(&[&tlv(SEQUENCE, &tbs), &seq(&[]), &bits(&[0])])
}

#[test]
fn the_test_pki_keys_are_p256() {
    let name = key_algorithm(tunnelward_testpki::CONNECTOR.0);
    assert_eq!(name.as_deref(), Some("ECDSA P-256"));
}

#[test]
fn each_known_algorithm_is_named() {
    let alone = |id: &[u8]| seq(&[&seq(&[&oid(id)]), &bits(&[1, 2])]);
    assert_eq!(
        key_algorithm(&cert(&alone(NAMED[0].0), true)).as_deref(),
        Some("Ed25519")
    );
    assert_eq!(
        key_algorithm(&cert(&alone(NAMED[3].0), false)).as_deref(),
        Some("ML-DSA-65")
    );
    let p384 = seq(&[&seq(&[&oid(EC_PUBLIC_KEY), &oid(NAMED[6].0)]), &bits(&[4])]);
    assert_eq!(
        key_algorithm(&cert(&p384, true)).as_deref(),
        Some("ECDSA P-384")
    );
    let modulus = [&[0][..], &[0xc5; 256]].concat();
    let rsa_key = seq(&[&tlv(INTEGER, &modulus), &tlv(INTEGER, &[1, 0, 1])]);
    let rsa = seq(&[&seq(&[&oid(RSA), &tlv(0x05, &[])]), &bits(&rsa_key)]);
    assert_eq!(
        key_algorithm(&cert(&rsa, true)).as_deref(),
        Some("RSA 2048")
    );
    let odd = seq(&[&seq(&[&oid(&[0x2a, 0x03])]), &bits(&[1])]);
    assert_eq!(
        key_algorithm(&cert(&odd, true)).as_deref(),
        Some("unknown 2a03")
    );
    assert_eq!(key_algorithm(b"not a certificate"), None);
}
