// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn rfc_4648_vectors_without_padding() {
    for (text, bytes) in [
        ("", &b""[..]),
        ("Zg", b"f"),
        ("Zm8", b"fo"),
        ("Zm9v", b"foo"),
        ("Zm9vYg", b"foob"),
        ("Zm9vYmE", b"fooba"),
        ("Zm9vYmFy", b"foobar"),
    ] {
        assert_eq!(decode(text).as_deref(), Some(bytes), "{text}");
    }
    assert_eq!(decode("-_8").as_deref(), Some(&[0xfb, 0xff][..]));
}

#[test]
fn standard_base64_with_padding() {
    assert_eq!(decode_standard("Zm9vYg==").as_deref(), Some(&b"foob"[..]));
    assert_eq!(decode_standard("+/8=").as_deref(), Some(&[0xfb, 0xff][..]));
    assert_eq!(decode_standard("Zm9vYg"), None, "unpadded");
    assert_eq!(decode_standard("-_8="), None, "url alphabet");
    assert_eq!(decode_standard("Z==="), None);
}

#[test]
fn encoding_round_trips() {
    for bytes in [&b""[..], b"f", b"fo", b"foo", b"foob", &[0xfb, 0xff]] {
        assert_eq!(decode(&encode(bytes)).as_deref(), Some(bytes));
    }
    assert_eq!(encode(b"foobar"), "Zm9vYmFy");
}

#[test]
fn padding_bad_lengths_and_stray_bits_are_refused() {
    assert_eq!(decode("Zg=="), None);
    assert_eq!(decode("Z"), None);
    assert_eq!(decode("Zh"), None, "stray bits");
    assert_eq!(decode("Zm9+"), None, "standard alphabet");
}
