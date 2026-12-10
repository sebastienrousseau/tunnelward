// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn bundle() -> Bundle {
    Bundle {
        version: 3,
        issued_ms: 1,
        publisher: "ops-7".into(),
        policy: "default = \"deny\"\n".into(),
    }
}

#[test]
fn a_sealed_bundle_opens_only_under_its_key() {
    let key = SigningKey::generate().unwrap().0;
    let public = key.public_key();
    let other = SigningKey::generate().unwrap().0.public_key();
    let text = seal(&bundle(), &key).unwrap();
    assert_eq!(open(text.as_bytes(), &public).unwrap(), bundle());
    assert!(open(text.as_bytes(), &other).is_err());
}

#[test]
fn a_changed_payload_or_signature_does_not_open() {
    let key = SigningKey::generate().unwrap().0;
    let public = key.public_key();
    let text = seal(&bundle(), &key).unwrap();
    let mut envelope: Envelope = serde_json::from_str(&text).unwrap();
    let mut forged = bundle();
    forged.policy = "default = \"allow\"\n".into();
    envelope.payload = b64::encode(&serde_json::to_vec(&forged).unwrap());
    let tampered = serde_json::to_vec(&envelope).unwrap();
    assert!(
        open(&tampered, &public)
            .unwrap_err()
            .contains("does not verify")
    );
    assert!(open(b"{}", &public).is_err());
}
