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

#[test]
fn an_unknown_curve_and_odd_rsa_keys_are_still_named() {
    let curve = seq(&[&seq(&[&oid(EC_PUBLIC_KEY), &oid(&[0x2a])]), &bits(&[4])]);
    assert_eq!(
        key_algorithm(&cert(&curve, true)).as_deref(),
        Some("ECDSA unknown curve 2a")
    );
    let rsa = |key: &[u8]| seq(&[&seq(&[&oid(RSA)]), &tlv(BIT_STRING, key)]);
    // Unused bits in the BIT STRING, then a key that is not two INTEGERs.
    let unused = [&[1][..], &seq(&[&tlv(INTEGER, &[1]), &tlv(INTEGER, &[1])])].concat();
    let not_two = [&[0][..], &seq(&[&tlv(INTEGER, &[1])])].concat();
    for key in [unused, not_two] {
        assert_eq!(
            key_algorithm(&cert(&rsa(&key), true)).as_deref(),
            Some("RSA")
        );
    }
}

#[test]
fn a_misshapen_key_or_certificate_has_no_algorithm() {
    let ed25519 = [&seq(&[&oid(NAMED[0].0)])[..], &bits(&[1, 2])].concat();
    assert_eq!(
        key_algorithm(&cert(&tlv(SEQUENCE, &ed25519), true)).as_deref(),
        Some("Ed25519"),
        "the shape that reads"
    );
    let no_key = seq(&[&seq(&[&oid(NAMED[0].0)])]);
    assert_eq!(key_algorithm(&cert(&no_key, true)), None, "no BIT STRING");
    let no_oid = seq(&[&seq(&[&tlv(0x05, &[])]), &bits(&[1])]);
    assert_eq!(key_algorithm(&cert(&no_oid, true)), None, "no identifier");
    // The same key in a SET, not a SEQUENCE.
    assert_eq!(
        key_algorithm(&cert(&tlv(0x31, &ed25519), true)),
        None,
        "the key field"
    );
    // The same certificate with its tbsCertificate in a SET.
    let whole = cert(&tlv(SEQUENCE, &ed25519), true);
    let mut content = der::whole(&whole, SEQUENCE).unwrap_or_default().to_vec();
    content[0] = 0x31;
    assert_eq!(
        key_algorithm(&tlv(SEQUENCE, &content)),
        None,
        "the tbsCertificate"
    );
}
