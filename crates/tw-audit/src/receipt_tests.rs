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

#[test]
fn an_oversized_text_or_an_unknown_version_is_refused() {
    let (key, _) = composite::SigningKey::generate().unwrap();
    let public = key.public_key();
    let long = Receipt {
        path: "/".repeat(MAX_LEN),
        ..sample()
    };
    let long = issue(&key, &crate::key_id(&public), &long).unwrap();
    assert_eq!(
        verify(&public, &long),
        Err(Error::Malformed),
        "signed, but too long"
    );
    let signed = |payload: &[u8]| {
        let signature = key.sign(&[LABEL, payload].concat()).unwrap();
        format!("{}.{}", b64::encode(payload), b64::encode(&signature))
    };
    let mut body = sample();
    body.v = 2;
    body.key = crate::key_id(&public);
    let v2 = serde_json::to_vec(&body).unwrap();
    assert_eq!(verify(&public, &signed(&v2)), Err(Error::Payload));
    assert_eq!(verify(&public, &signed(b"[]")), Err(Error::Payload));
}

#[test]
fn a_set_issue_time_is_kept() {
    let (key, _) = composite::SigningKey::generate().unwrap();
    let public = key.public_key();
    let body = Receipt {
        issued: 5,
        ..sample()
    };
    let text = issue(&key, &crate::key_id(&public), &body).unwrap();
    assert_eq!(verify(&public, &text).unwrap().issued, 5);
}

#[test]
fn each_error_says_what_went_wrong() {
    let said = [
        (Error::Malformed, "not a receipt"),
        (Error::Signature, "the signature does not verify"),
        (Error::Payload, "the payload is not a version 1 receipt"),
        (Error::Key, "signed by another key"),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
}
