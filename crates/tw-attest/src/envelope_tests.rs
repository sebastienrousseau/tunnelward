// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn pae_matches_the_dsse_specification_example() {
    // DSSE protocol.md: PAE("http://example.com/HelloWorld", "hello world").
    let out = pae("http://example.com/HelloWorld", b"hello world");
    assert_eq!(
        out,
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    );
}

#[test]
fn reads_both_shapes_and_both_alphabets() {
    let bare = br#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AQI"}]}"#;
    let e = Envelope::parse(bare, 8).unwrap();
    assert_eq!(
        (e.payload.as_slice(), e.signatures[0].as_slice()),
        (&b"{}"[..], &[1, 2][..])
    );
    let bundle = br#"{"mediaType":"x","dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AQI="}]}}"#;
    assert_eq!(Envelope::parse(bundle, 8).unwrap(), e);
}

#[test]
fn signatures_must_be_an_array() {
    let doc = br#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":5}"#;
    assert_eq!(Envelope::parse(doc, 8), Err(NOT_AN_ENVELOPE));
}

#[test]
fn refuses_what_is_not_a_signed_statement() {
    let cases: [&[u8]; 5] = [
        b"not json",
        br#"{"payloadType":"text/plain","payload":"e30=","signatures":[{"sig":"AQI="}]}"#,
        br#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}"#,
        br#"{"payloadType":"application/vnd.in-toto+json","payload":"*","signatures":[{"sig":"AQI="}]}"#,
        br#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"*"}]}"#,
    ];
    for case in cases {
        assert!(Envelope::parse(case, 8).is_err());
    }
    let many = format!(
        r#"{{"payloadType":"{PAYLOAD_TYPE}","payload":"e30=","signatures":[{}]}}"#,
        [r#"{"sig":"AQI="}"#; 9].join(",")
    );
    let too_many = Err(Error::Envelope("more signatures than the gateway allows"));
    assert_eq!(Envelope::parse(many.as_bytes(), 8), too_many);
    assert!(Envelope::parse(many.as_bytes(), 9).is_ok());
    let bundle = format!(r#"{{"dsseEnvelope":{many}}}"#);
    assert_eq!(Envelope::parse(bundle.as_bytes(), 8), too_many);
    // Counted before any is decoded: nine undecodable signatures are
    // refused for their number, not their content.
    let junk = many.replace("AQI=", "*");
    assert_eq!(Envelope::parse(junk.as_bytes(), 8), too_many);
    let bare = br#"{"signatures":[{"sig":"AQI="}]}"#;
    assert!(Envelope::parse(bare, 8).is_err(), "no payload");
}
