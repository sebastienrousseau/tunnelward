// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn keys_of_each_kind_parse_and_others_are_skipped() {
    let set = br#"{"keys":[
        {"kty":"EC","crv":"P-256","kid":"ec","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        {"kty":"RSA","kid":"rsa","n":"AQAB","e":"AQAB","alg":"RS256"},
        {"kty":"OKP","crv":"Ed25519","kid":"ed","x":"AAAA"},
        {"kty":"oct","k":"c2VjcmV0"},
        {"kty":"EC","crv":"P-384","x":"AA","y":"AA"},
        {"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"},
        {"kty":"EC","crv":"P-256","x":"AA","y":"AA"},
        "not a key"
    ]}"#;
    let keys = parse_set(set).unwrap_or_default();
    let kids: Vec<_> = keys.iter().filter_map(|k| k.kid.as_deref()).collect();
    assert_eq!(kids, ["ec", "rsa", "ed"]);
    assert!(keys[1].fits(Alg::Rs256, "RS256"));
    assert!(!keys[1].fits(Alg::Ps256, "PS256"), "its alg is RS256");
    assert!(!keys[0].fits(Alg::EdDsa, "EdDSA"));
    assert_eq!(parse_set(b"[]"), None);
}

/// RFC 7638 section 3.1: the example key and its thumbprint.
#[test]
fn the_rfc_7638_example_thumbprint() {
    let n = concat!(
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtV",
        "T86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64t",
        "Z_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2Q",
        "vzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbO",
        "pbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_",
        "xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
    );
    let jwk =
        serde_json::json!({"kty": "RSA", "n": n, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"});
    let key = parse_public(&jwk).map(|k| k.thumbprint());
    assert_eq!(
        key.as_deref(),
        Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    );
}

#[test]
fn a_jwk_with_a_private_part_is_refused() {
    let public = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"});
    assert!(parse_public(&public).is_some());
    let private = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA", "d": "AAAA"});
    assert!(parse_public(&private).is_none());
}

/// One DER TLV's content and the rest: test-only, definite lengths.
fn tlv(der: &[u8]) -> (&[u8], &[u8]) {
    let (len, at) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        n => {
            let count = usize::from(n & 0x7f);
            let len = der[2..2 + count]
                .iter()
                .fold(0, |a, &b| a << 8 | usize::from(b));
            (len, 2 + count)
        }
    };
    (&der[at..at + len], &der[at + len..])
}

/// A fresh RSA key as a [`Key`], and the key pair to sign with.
fn rsa_key() -> (Key, aws_lc_rs::rsa::KeyPair) {
    let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        .unwrap_or_else(|_| panic!("RSA key generation"));
    let der = aws_lc_rs::signature::KeyPair::public_key(&pair)
        .as_ref()
        .to_vec();
    let (seq, _) = tlv(&der);
    let (n, rest) = tlv(seq);
    let (e, _) = tlv(rest);
    let material = Material::rsa(n, e);
    (
        Key {
            kid: None,
            alg: None,
            material,
        },
        pair,
    )
}

#[test]
fn rs256_and_ps256_signatures_verify_and_tampering_does_not() {
    use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RSA_PSS_SHA256};
    let (key, pair) = rsa_key();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    for (alg, padding) in [
        (
            Alg::Rs256,
            &RSA_PKCS1_SHA256 as &'static dyn aws_lc_rs::signature::RsaEncoding,
        ),
        (Alg::Ps256, &RSA_PSS_SHA256),
    ] {
        let mut sig = vec![0; pair.public_modulus_len()];
        pair.sign(padding, &rng, b"header.payload", &mut sig)
            .unwrap_or_else(|_| panic!("signing"));
        assert!(key.verifies(alg, b"header.payload", &sig), "{alg:?}");
        assert!(
            !key.verifies(alg, b"header.payloaD", &sig),
            "{alg:?} tampered"
        );
        assert!(
            !key.verifies(Alg::Es256, b"header.payload", &sig),
            "wrong algorithm"
        );
    }
}

#[test]
fn only_asymmetric_algorithms_are_named() {
    for name in ["HS256", "none", "ES384", "RS512", ""] {
        assert_eq!(Alg::named(name), None, "{name}");
    }
}
