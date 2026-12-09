// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn a_call_and_its_answer_round_trip_and_bind_their_aad() {
    let key = PrivateKeyXWing::generate().unwrap();
    let sealed = seal(
        key.public_key(),
        b"tools/call\0transfer",
        br#"{"amount":5}"#,
    )
    .unwrap();
    let (plain, response) = open(
        &key,
        b"tools/call\0transfer",
        &sealed.enc,
        &sealed.ciphertext,
    )
    .unwrap();
    assert_eq!(plain, br#"{"amount":5}"#);
    let answer = response.seal(br#"{"result":{"ok":true}}"#).unwrap();
    assert_eq!(
        sealed.response.open(&answer).unwrap(),
        br#"{"result":{"ok":true}}"#
    );

    let swapped = open(
        &key,
        b"tools/call\0read_balance",
        &sealed.enc,
        &sealed.ciphertext,
    );
    assert_eq!(
        swapped.unwrap_err(),
        HpkeError::Open,
        "the tool name is bound"
    );
    let other = PrivateKeyXWing::generate().unwrap();
    let elsewhere = open(
        &other,
        b"tools/call\0transfer",
        &sealed.enc,
        &sealed.ciphertext,
    );
    assert_eq!(
        elsewhere.unwrap_err(),
        HpkeError::Open,
        "only the connector's key opens it"
    );
    let mut tampered = answer.clone();
    tampered[0] ^= 1;
    assert_eq!(
        sealed.response.open(&tampered).unwrap_err(),
        HpkeError::Open
    );
    let another = seal(key.public_key(), b"tools/call\0transfer", b"{}").unwrap();
    assert!(
        another.response.open(&answer).is_err(),
        "each call has its own answer key"
    );
}
