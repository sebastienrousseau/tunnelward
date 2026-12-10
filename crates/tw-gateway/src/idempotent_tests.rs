// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn stored_answers_round_trip() {
    let with = Stored {
        fingerprint: [7; 32],
        answer: Some((
            201,
            Some(Bytes::from_static(b"application/json")),
            Bytes::from_static(b"{}"),
        )),
    };
    let back = Stored::decode(with.encode());
    assert_eq!(back.as_ref().map(|s| s.fingerprint), Some([7; 32]));
    assert_eq!(back.and_then(|s| s.answer), with.answer);
    let without = Stored {
        fingerprint: [1; 32],
        answer: None,
    };
    assert!(Stored::decode(without.encode()).is_some_and(|s| s.answer.is_none()));
    assert!(Stored::decode(Bytes::from_static(b"short")).is_none());
}
