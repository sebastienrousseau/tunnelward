// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn sample() -> Receipt {
    Receipt {
        request_id: "01JC0000000000000000000000".into(),
        method: "POST".into(),
        path: "/mcp".into(),
        evidence: "cryptographic".into(),
        calls: vec![Call {
            method: "tools/call".into(),
            tool: Some("pay".into()),
            arguments: Some(crate::digest(b"{}")),
        }],
        decision: "forwarded".into(),
        status: 200,
        ..Receipt::default()
    }
}

#[test]
fn a_receipt_verifies_offline_and_any_change_breaks_it() {
    let (key, _) = composite::SigningKey::generate().unwrap();
    let public = key.public_key();
    let text = issue(&key, &crate::key_id(&public), &sample()).unwrap();
    let got = verify(&public, &text).unwrap();
    assert_eq!(got.v, 1);
    assert_eq!(got.calls, sample().calls);
    assert!(got.issued > 0);

    let (payload, signature) = text.split_once('.').unwrap();
    let json = String::from_utf8(b64::decode(payload).unwrap()).unwrap();
    for (from, to) in [
        ("200", "201"),
        ("forwarded", "refused"),
        ("\"pay\"", "\"pax\""),
    ] {
        let changed = b64::encode(json.replacen(from, to, 1).as_bytes());
        assert_eq!(
            verify(&public, &format!("{changed}.{signature}")),
            Err(Error::Signature),
            "{from}"
        );
    }
}

#[test]
fn other_keys_and_garbage_are_refused() {
    let (key, _) = composite::SigningKey::generate().unwrap();
    let (other, _) = composite::SigningKey::generate().unwrap();
    let text = issue(&key, &crate::key_id(&key.public_key()), &sample()).unwrap();
    assert_eq!(verify(&other.public_key(), &text), Err(Error::Signature));
    let lying = issue(&key, "0000000000000000", &sample()).unwrap();
    assert_eq!(verify(&key.public_key(), &lying), Err(Error::Key));
    assert_eq!(verify(&key.public_key(), "x"), Err(Error::Malformed));
    assert_eq!(verify(&key.public_key(), "!.!"), Err(Error::Malformed));
}
