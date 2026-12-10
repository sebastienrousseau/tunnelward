// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::x509::{oid, seq, tlv};

const INTEGER: u8 = 0x02;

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

/// A certificate shell whose tbsCertificate holds `fields`.
fn cert_of(fields: &[&[u8]]) -> Vec<u8> {
    seq(&[&seq(fields), &seq(&[]), &tlv(0x03, &[0])])
}

/// An `[3]` extensions field holding `extensions`.
fn extensions(extensions: &[&[u8]]) -> Vec<u8> {
    tlv(EXTENSIONS, &seq(extensions))
}

/// The subjectAltName extension naming the URI `uri`.
fn san(uri: &[u8]) -> Vec<u8> {
    let names = seq(&[&tlv(URI, uri)]);
    seq(&[&oid(SUBJECT_ALT_NAME), &tlv(OCTET_STRING, &names)])
}

#[test]
fn the_spiffe_id_is_found_whatever_else_is_there() {
    let id = b"spiffe://example.org/w";
    let critical = {
        let names = seq(&[&tlv(URI, id)]);
        seq(&[
            &oid(SUBJECT_ALT_NAME),
            &tlv(0x01, &[0xff]),
            &tlv(OCTET_STRING, &names),
        ])
    };
    let other = seq(&[&oid(&[0x55, 0x1d, 0x13]), &tlv(OCTET_STRING, &seq(&[]))]);
    for cert in [
        cert_of(&[&extensions(&[&critical])]),
        cert_of(&[&extensions(&[&other, &san(id)])]),
    ] {
        assert_eq!(spiffe_id(&cert).as_deref(), Ok("spiffe://example.org/w"));
    }
}

#[test]
fn no_extensions_or_no_alternative_name_is_no_spiffe_id() {
    let basic = seq(&[&oid(&[0x55, 0x1d, 0x13]), &tlv(OCTET_STRING, &seq(&[]))]);
    for cert in [
        cert_of(&[&tlv(INTEGER, &[1])]),
        cert_of(&[&extensions(&[&basic])]),
    ] {
        assert_eq!(spiffe_id(&cert), Err(SvidError::NoSpiffeId));
    }
}

#[test]
fn two_uris_are_several() {
    let names = seq(&[&tlv(URI, b"spiffe://a/x"), &tlv(URI, b"spiffe://a/y")]);
    let two = seq(&[&oid(SUBJECT_ALT_NAME), &tlv(OCTET_STRING, &names)]);
    assert_eq!(
        spiffe_id(&cert_of(&[&extensions(&[&two])])),
        Err(SvidError::SeveralUris)
    );
}

#[test]
fn an_ambiguous_or_misshapen_certificate_is_malformed() {
    let id = san(b"spiffe://a/x");
    let cases: [(&str, Vec<u8>); 5] = [
        ("not three parts", seq(&[&seq(&[])])),
        (
            "two extension fields",
            cert_of(&[&extensions(&[&id]), &extensions(&[&id])]),
        ),
        (
            "two alternative names",
            cert_of(&[&extensions(&[&id, &id])]),
        ),
        (
            "the alternative name in a SET",
            cert_of(&[&extensions(&[&tlv(0x31, &id[2..])])]),
        ),
        (
            "an extension without a value",
            cert_of(&[&extensions(&[&seq(&[&oid(SUBJECT_ALT_NAME)])])]),
        ),
    ];
    for (what, cert) in cases {
        assert_eq!(spiffe_id(&cert), Err(SvidError::Malformed), "{what}");
    }
}

#[test]
fn every_error_reads_as_a_sentence() {
    let said = [
        (SvidError::Malformed, "the certificate does not parse"),
        (
            SvidError::SeveralUris,
            "the certificate names more than one URI",
        ),
        (
            SvidError::NotSpiffe("https://x".into()),
            "the certificate's URI \"https://x\" is not a SPIFFE ID",
        ),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
}
