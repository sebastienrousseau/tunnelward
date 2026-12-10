// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the crate's keys print, which is never key material, and what
//! its errors say.

use std::error::Error as _;
use std::sync::Arc;

use tunnelward_crypto::composite::SigningKey;
use tunnelward_crypto::hpke::{Aead, HpkeError, setup_sender};
use tunnelward_crypto::rustls::RootCertStore;
use tunnelward_crypto::xwing::{PrivateKeyXWing, XWing};
use tunnelward_crypto::{
    ClientAuth, Error, Identity, KeyExchange, RotatingIdentity, blind, server_config,
};
use tunnelward_testpki::{self as pki, identity};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn keys_and_contexts_print_their_kind_and_nothing_else() -> Res<()> {
    let xwing = PrivateKeyXWing::generate()?;
    assert_eq!(format!("{xwing:?}"), "PrivateKeyXWing(..)");
    let sealed = blind::seal(xwing.public_key(), b"aad", b"secret")?;
    assert_eq!(format!("{:?}", sealed.response), "ResponseKey(..)");
    let (_, context) = setup_sender::<XWing>(xwing.public_key(), b"info", Aead::Aes128Gcm)?;
    assert_eq!(format!("{context:?}"), "Context { seq: 0, .. }");
    let (signing, _) = SigningKey::generate()?;
    assert_eq!(format!("{signing:?}"), "SigningKey { .. }");
    let rotating = RotatingIdentity::new(identity(pki::CONNECTOR))?;
    assert_eq!(format!("{rotating:?}"), "RotatingIdentity { .. }");
    Ok(())
}

#[test]
fn an_identity_without_a_certificate_is_refused() -> Res<()> {
    let empty = Identity {
        chain: Vec::new(),
        key: identity(pki::CONNECTOR).key,
    };
    let err = RotatingIdentity::new(empty).err().ok_or("loaded")?;
    assert_eq!(
        err.to_string(),
        "TLS configuration: peer sent no certificates"
    );
    assert_eq!(
        err.source().map(ToString::to_string).as_deref(),
        Some("peer sent no certificates")
    );
    Ok(())
}

#[test]
fn an_empty_root_store_cannot_verify_clients() -> Res<()> {
    let auth = ClientAuth::Required(Arc::new(RootCertStore::empty()));
    let err = server_config(identity(pki::GATEWAY), auth, KeyExchange::default(), &[])
        .err()
        .ok_or("built")?;
    assert!(matches!(err, Error::Verifier(_)), "{err:?}");
    let said = err.to_string();
    assert!(said.starts_with("client certificate verifier: "), "{said}");
    let cause = err.source().map(ToString::to_string).ok_or("no source")?;
    assert!(said.ends_with(&cause), "{said} / {cause}");
    Ok(())
}

#[test]
fn hpke_and_key_errors_say_what_went_wrong() {
    let said = [
        (HpkeError::Key, "HPKE: a key or encapsulation is malformed"),
        (HpkeError::Kem, "HPKE: the KEM failed"),
        (HpkeError::Open, "HPKE: the ciphertext does not open"),
        (
            HpkeError::MessageLimit,
            "HPKE: too many messages for one context",
        ),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
    let err = SigningKey::from_bytes(b"junk").err().map(|e| e.to_string());
    assert_eq!(err.as_deref(), Some("not a composite key"));
}
