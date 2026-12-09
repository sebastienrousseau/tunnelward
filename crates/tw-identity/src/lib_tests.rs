// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// A certificate shell around `general_names`: tbs, algorithm, bits.
fn cert_with(general_names: &[u8]) -> Vec<u8> {
    let tlv = |tag: u8, content: &[u8]| {
        let mut out = vec![tag, u8::try_from(content.len()).unwrap_or(0)];
        out.extend_from_slice(content);
        out
    };
    let names = tlv(SEQUENCE, general_names);
    let san = [tlv(OID, SUBJECT_ALT_NAME), tlv(OCTET_STRING, &names)].concat();
    let extensions = tlv(EXTENSIONS, &tlv(SEQUENCE, &tlv(SEQUENCE, &san)));
    let tbs = tlv(SEQUENCE, &extensions);
    tlv(
        SEQUENCE,
        &[tbs, tlv(SEQUENCE, &[]), tlv(0x03, &[0])].concat(),
    )
}

#[test]
fn a_uri_that_is_not_spiffe_is_named() {
    let cert = cert_with(&[&[URI, 9][..], b"https://x"].concat());
    assert_eq!(
        spiffe_id(&cert),
        Err(SvidError::NotSpiffe("https://x".into()))
    );
}

#[test]
fn a_non_ascii_uri_is_malformed() {
    let cert = cert_with(&[URI, 2, 0xc3, 0xa9]);
    assert_eq!(spiffe_id(&cert), Err(SvidError::Malformed));
}

#[test]
fn errors_read_as_sentences() {
    assert_eq!(
        SvidError::NoSpiffeId.to_string(),
        "the certificate names no SPIFFE ID"
    );
}
