// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn reads_both_kinds_and_refuses_others() {
    let p256 = include_bytes!("../tests/vectors/cosign-p256.pub");
    let ed = include_bytes!("../tests/vectors/ed25519.pub");
    assert_eq!(TrustedKey::from_pem(p256).unwrap().kind(), "ECDSA P-256");
    assert_eq!(TrustedKey::from_pem(ed).unwrap().kind(), "Ed25519");
    assert!(
        TrustedKey::from_pem(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n").is_err()
    );
    assert!(TrustedKey::from_spki(&[0x30, 0x00]).is_err());
}
