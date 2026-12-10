// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::time::{Duration, SystemTime};

use super::super::Ca;
use super::*;

type Res = Result<(), Box<dyn std::error::Error>>;

const ID: &str = "spiffe://example.org/connector";

fn ca() -> Result<Ca, EnrolError> {
    let (cert, key) = Ca::generate("Test CA", Duration::from_secs(86_400), SystemTime::now())?;
    Ca::load(&cert, &key)
}

#[test]
fn pem_wraps_base64_at_64_columns() {
    assert_eq!(
        pem("X", b"hello"),
        "-----BEGIN X-----\naGVsbG8=\n-----END X-----\n"
    );
    let long = pem("X", &[0; 48]);
    let lines: Vec<&str> = long.lines().collect();
    assert_eq!(lines.len(), 3, "48 bytes are exactly one 64-column line");
    assert_eq!(lines[1].len(), 64);
    assert_eq!(pem("X", &[0; 49]).lines().nth(2), Some("AA=="));
}

#[test]
fn a_tampered_request_is_refused() -> Res {
    let mut csr = request(&new_key()?)?;
    // The last byte is in the signature.
    let last = csr.len() - 1;
    csr[last] ^= 1;
    assert_eq!(requested_key(&csr), Err(EnrolError::BadSignature));
    let mut csr = request(&new_key()?)?;
    // Byte 40 is inside the public key the signature covers.
    csr[40] ^= 1;
    assert!(requested_key(&csr).is_err());
    assert_eq!(
        requested_key(b"junk"),
        Err(EnrolError::Malformed("the signing request"))
    );
    Ok(())
}

#[test]
fn a_renewal_proof_verifies_only_with_the_certified_key() -> Res {
    let ca = ca()?;
    let key = new_key()?;
    let svid = ca.issue(
        ID,
        &requested_key(&request(&key)?)?,
        Duration::from_secs(60),
        SystemTime::now(),
    )?;
    let proof = sign(&key, b"next request")?;
    assert!(verify(&svid, b"next request", &proof));
    assert!(!verify(&svid, b"another request", &proof));
    assert!(!verify(
        &svid,
        b"next request",
        &sign(&new_key()?, b"next request")?
    ));
    Ok(())
}

/// `csr` taken apart: the request info's tag and content, the algorithm,
/// the signature's BIT STRING content.
fn parts(csr: &[u8]) -> (u8, Vec<u8>, Vec<u8>, Vec<u8>) {
    let content = der::whole(csr, SEQUENCE).unwrap();
    let info = x509::raw(content).unwrap();
    let outer = der::items(info.rest).unwrap();
    (
        info.tag,
        info.content.to_vec(),
        outer[0].1.to_vec(),
        outer[1].1.to_vec(),
    )
}

/// A request from `parts`, signature unchanged.
fn rebuilt(tag: u8, info: &[u8], algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
    seq(&[
        &tlv(tag, info),
        &seq(&[algorithm]),
        &tlv(BIT_STRING, signature),
    ])
}

#[test]
fn a_misshapen_request_is_malformed_before_its_signature_is_checked() -> Res {
    let (tag, info, algorithm, signature) = parts(&request(&new_key()?)?);
    let algorithm = der::items(&algorithm).unwrap()[0].1.to_vec();
    let algorithm = oid(&algorithm);
    assert!(requested_key(&rebuilt(tag, &info, &algorithm, &signature)).is_ok());
    let mut v1 = info.clone();
    v1[2] = 1; // INTEGER 0, the version, becomes 1
    let other = oid(&[0x2a, 0x03]);
    let cases = [
        (
            "info not a SEQUENCE",
            rebuilt(0x31, &info, &algorithm, &signature),
        ),
        ("version 1", rebuilt(tag, &v1, &algorithm, &signature)),
        ("another algorithm", rebuilt(tag, &info, &other, &signature)),
    ];
    for (what, csr) in cases {
        let refused = requested_key(&csr);
        assert_eq!(
            refused,
            Err(EnrolError::Malformed("the signing request")),
            "{what}"
        );
    }
    Ok(())
}

#[test]
fn a_key_that_does_not_load_cannot_sign() {
    assert_eq!(
        sign(b"junk", b"data"),
        Err(EnrolError::Malformed("the private key"))
    );
}
