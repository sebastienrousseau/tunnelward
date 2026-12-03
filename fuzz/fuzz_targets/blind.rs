// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Gateway-blind mode's open (ADR 0016), which a connector runs on
//! whatever an agent sends through the gateway. Arbitrary bytes as an
//! encapsulation and ciphertext must never panic or open. The same bytes
//! sealed for real must open to themselves, with the answer key both
//! sides derive, and fail to open once one ciphertext byte is changed.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tunnelward_crypto::blind::{open, seal};
use tunnelward_crypto::xwing::{CIPHERTEXT_LEN, PrivateKeyXWing};

fn key() -> &'static PrivateKeyXWing {
    static KEY: OnceLock<PrivateKeyXWing> = OnceLock::new();
    KEY.get_or_init(|| PrivateKeyXWing::generate().expect("a key"))
}

fuzz_target!(|data: &[u8]| {
    let key = key();

    // Hostile input: an encapsulation of the right length when there are
    // enough bytes (so decapsulation runs), the rest as the ciphertext.
    let (enc, ciphertext) = data.split_at(data.len().min(CIPHERTEXT_LEN));
    assert!(open(key, b"", enc, ciphertext).is_err(), "opened bytes nobody sealed");

    // The same bytes sealed for real, bound to themselves as the AAD.
    let sealed = seal(key.public_key(), data, data).expect("seal");
    let (plaintext, response) = open(key, data, &sealed.enc, &sealed.ciphertext).expect("open");
    assert_eq!(plaintext, data);
    let answer = response.seal(data).expect("seal the answer");
    assert_eq!(sealed.response.open(&answer).expect("open the answer"), data);

    let mut changed = sealed.ciphertext.clone();
    let i = data.len() % changed.len();
    changed[i] ^= 1;
    assert!(open(key, data, &sealed.enc, &changed).is_err(), "opened a changed ciphertext");
});
