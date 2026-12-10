// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

type Res = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_signature_verifies_with_its_key_only() -> Res {
    let (key, encoded) = SigningKey::generate()?;
    let public = key.public_key();
    assert_eq!(public.len(), PUBLIC_LEN);
    let sig = key.sign(b"snapshot")?;
    assert_eq!(sig.len(), SIGNATURE_LEN);
    assert!(verify(&public, b"snapshot", &sig));
    assert!(!verify(&public, b"another", &sig));
    let reloaded = SigningKey::from_bytes(&encoded)?;
    assert_eq!(reloaded.public_key(), public);
    let (other, _) = SigningKey::generate()?;
    assert!(!verify(&other.public_key(), b"snapshot", &sig));
    Ok(())
}

#[test]
fn each_component_must_verify() -> Res {
    let (key, _) = SigningKey::generate()?;
    let (public, sig) = (key.public_key(), key.sign(b"m")?);
    let (other, _) = SigningKey::generate()?;
    let other_sig = other.sign(b"m")?;
    let ed_swapped = [&other_sig[..ED25519_SIGNATURE], &sig[ED25519_SIGNATURE..]].concat();
    let ml_swapped = [&sig[..ED25519_SIGNATURE], &other_sig[ED25519_SIGNATURE..]].concat();
    assert!(!verify(&public, b"m", &ed_swapped), "a forged Ed25519 half");
    assert!(!verify(&public, b"m", &ml_swapped), "a forged ML-DSA half");
    assert!(
        !verify(&public, b"m", &sig[..ED25519_SIGNATURE]),
        "stripped"
    );
    Ok(())
}

#[test]
fn a_component_signature_does_not_verify_without_the_label() -> Res {
    let (key, _) = SigningKey::generate()?;
    let sig = key.sign(b"m")?;
    let plain = UnparsedPublicKey::new(&ED25519, &key.public_key()[..ED25519_PUBLIC])
        .verify(b"m", &sig[..ED25519_SIGNATURE]);
    assert!(plain.is_err());
    assert!(SigningKey::from_bytes(b"TWCK1\x00").is_err());
    Ok(())
}
