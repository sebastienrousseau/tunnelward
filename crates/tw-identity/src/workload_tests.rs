// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn endpoints_are_unix_paths() {
    assert_eq!(
        socket_path("unix:///run/spire/agent.sock"),
        Ok(PathBuf::from("/run/spire/agent.sock"))
    );
    assert_eq!(
        socket_path("unix:/tmp/a.sock"),
        Ok(PathBuf::from("/tmp/a.sock"))
    );
    for bad in [
        "tcp://127.0.0.1:8081",
        "unix:relative.sock",
        "/run/a.sock",
        "",
    ] {
        assert!(
            matches!(socket_path(bad), Err(WorkloadError::Endpoint(_))),
            "{bad}"
        );
    }
}

#[test]
fn concatenated_certificates_are_split_whole() {
    let two = [&[0x30, 2, 1, 2][..], &[0x30, 1, 9]].concat();
    assert_eq!(
        certificates(&two),
        Some(vec![vec![0x30, 2, 1, 2], vec![0x30, 1, 9]])
    );
    assert_eq!(certificates(&[0x30, 5, 1]), None);
}

/// Field `n` holding `bytes`, protobuf-encoded (short lengths only).
fn bytes_field(n: u8, bytes: &[u8]) -> Vec<u8> {
    [&[n << 3 | 2, u8::try_from(bytes.len()).unwrap()][..], bytes].concat()
}

/// An `X509SVID` with a one-byte-short certificate and a key.
fn an_svid(extra: &[u8]) -> Vec<u8> {
    [
        bytes_field(1, b"spiffe://a/x"),
        bytes_field(2, &[0x30, 1, 9]),
        bytes_field(3, b"key"),
        extra.to_vec(),
    ]
    .concat()
}

#[test]
fn unknown_fields_are_skipped() {
    let svid = an_svid(&[bytes_field(5, b"x"), vec![6 << 3, 1]].concat());
    let response = [bytes_field(1, &svid), vec![2 << 3, 7]].concat();
    let read = svids(&response).unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].spiffe_id, "spiffe://a/x");
    assert_eq!(read[0].chain, [vec![0x30, 1, 9]]);
    assert_eq!(read[0].key, b"key");
}

#[test]
fn a_message_without_a_whole_svid_is_malformed() {
    let refused = |response: &[u8]| svids(response).err();
    let without_key = bytes_field(1, &bytes_field(2, &[0x30, 1, 9]));
    let cases: [(&[u8], &str); 4] = [
        (&[], "no SVID in the message"),
        (&without_key, "an SVID without a certificate or key"),
        (&bytes_field(1, &[0x0a, 9]), "an X509SVID is not protobuf"),
        (
            &bytes_field(1, &bytes_field(1, &[0xff])),
            "a spiffe_id is not UTF-8",
        ),
    ];
    for (response, why) in cases {
        assert_eq!(refused(response), Some(WorkloadError::Malformed(why)));
    }
}

#[test]
fn an_svid_prints_no_key_and_errors_read_as_sentences() {
    let svid = svids(&bytes_field(1, &an_svid(&[]))).unwrap().remove(0);
    let shown = format!("{svid:?}");
    assert_eq!(
        shown,
        "Svid { spiffe_id: \"spiffe://a/x\", chain: 1, bundle: 0, .. }"
    );
    let sentences = [
        (
            WorkloadError::Endpoint("tcp://x".into()),
            "Workload API endpoint \"tcp://x\": give unix:/path",
        ),
        (
            WorkloadError::Connect("refused".into()),
            "Workload API: refused",
        ),
        (
            WorkloadError::Malformed("not protobuf"),
            "Workload API message: not protobuf",
        ),
        (WorkloadError::Ended, "the Workload API stream ended"),
    ];
    for (error, text) in sentences {
        assert_eq!(error.to_string(), text);
    }
}
