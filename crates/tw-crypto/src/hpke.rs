// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HPKE (RFC 9180), base mode, written here over aws-lc-rs's HMAC, HKDF
//! and AEADs (ADR 0016). The KEM is pluggable ([`Kem`]); gateway-blind
//! mode uses X-Wing ([`crate::xwing::XWing`]). Checked against RFC 9180's
//! test vectors.

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk};
use aws_lc_rs::hmac;

/// KDF id of HKDF-SHA256, the only KDF here.
const KDF_HKDF_SHA256: u16 = 0x0001;
/// The hash length of HKDF-SHA256.
const NH: usize = 32;
/// The nonce length of both AEADs.
const NN: usize = 12;
/// Mode base: no PSK, no sender authentication.
const MODE_BASE: u8 = 0x00;

/// Why an HPKE operation failed. Deliberately coarse: a recipient
/// learns no more than "it did not open".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HpkeError {
    /// A key or an encapsulation of the wrong length or form.
    Key,
    /// The KEM failed (an encapsulation key check, a degenerate share).
    Kem,
    /// The ciphertext did not authenticate.
    Open,
    /// The sequence number would wrap.
    MessageLimit,
}

impl core::fmt::Display for HpkeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Key => "HPKE: a key or encapsulation is malformed",
            Self::Kem => "HPKE: the KEM failed",
            Self::Open => "HPKE: the ciphertext does not open",
            Self::MessageLimit => "HPKE: too many messages for one context",
        })
    }
}

impl std::error::Error for HpkeError {}

/// A KEM HPKE can run on: its id, and encapsulation to a public key.
/// Decapsulation belongs to the private key type.
pub trait Kem {
    /// The KEM id in the HPKE registry.
    const ID: u16;
    /// Encapsulates to `public`: the shared secret and the encapsulation.
    ///
    /// # Errors
    ///
    /// [`HpkeError::Key`] or [`HpkeError::Kem`].
    fn encap(public: &[u8]) -> Result<([u8; 32], Vec<u8>), HpkeError>;
}

/// The AEADs offered: both are in every runtime the SDKs target
/// (`WebCrypto` has no ChaCha20-Poly1305).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Aead {
    /// AES-128-GCM, id 0x0001.
    Aes128Gcm,
    /// AES-256-GCM, id 0x0002.
    Aes256Gcm,
}

impl Aead {
    fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
        }
    }

    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
        }
    }
}

/// `"HPKE" || kem || kdf || aead`, or `"KEM" || kem` for a KEM's own
/// labels.
pub(crate) fn suite_id(kem: u16, aead: Option<Aead>) -> Vec<u8> {
    match aead {
        Some(aead) => [
            b"HPKE".as_slice(),
            &kem.to_be_bytes(),
            &KDF_HKDF_SHA256.to_be_bytes(),
            &aead.id().to_be_bytes(),
        ]
        .concat(),
        None => [b"KEM".as_slice(), &kem.to_be_bytes()].concat(),
    }
}

/// An output length for aws-lc-rs's HKDF-Expand.
struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// `LabeledExtract(salt, label, ikm)`: HKDF-Extract is HMAC(salt, ikm)
/// (RFC 5869), computed directly so its bytes are available.
pub(crate) fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; NH] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let mut context = hmac::Context::with_key(&key);
    for part in [b"HPKE-v1".as_slice(), suite, label, ikm] {
        context.update(part);
    }
    let mut prk = [0u8; NH];
    prk.copy_from_slice(context.sign().as_ref());
    prk
}

/// `LabeledExpand(prk, label, info, L)`.
pub(crate) fn labeled_expand(
    prk: &[u8; NH],
    suite: &[u8],
    (label, info): (&[u8], &[u8]),
    out: &mut [u8],
) -> Result<(), HpkeError> {
    let length = u16::try_from(out.len())
        .map_err(|_| HpkeError::Key)?
        .to_be_bytes();
    let parts = [&length[..], b"HPKE-v1", suite, label, info];
    Prk::new_less_safe(HKDF_SHA256, prk)
        .expand(&parts, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| HpkeError::Key)
}

/// An HPKE context: the key and base nonce of its one direction, its
/// sequence number, and the exporter secret.
pub struct Context {
    key: LessSafeKey,
    base_nonce: [u8; NN],
    exporter: [u8; NH],
    suite: Vec<u8>,
    seq: u64,
}

impl core::fmt::Debug for Context {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Context")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// `KeySchedule` in base mode.
pub(crate) fn key_schedule(
    kem: u16,
    aead: Aead,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<Context, HpkeError> {
    let suite = suite_id(kem, Some(aead));
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
    let context = [&[MODE_BASE][..], &psk_id_hash, &info_hash].concat();
    let secret = labeled_extract(&suite, shared_secret, b"secret", b"");
    let algorithm = aead.algorithm();
    let mut key = vec![0u8; algorithm.key_len()];
    labeled_expand(&secret, &suite, (b"key", &context), &mut key)?;
    let mut base_nonce = [0u8; NN];
    labeled_expand(&secret, &suite, (b"base_nonce", &context), &mut base_nonce)?;
    let mut exporter = [0u8; NH];
    labeled_expand(&secret, &suite, (b"exp", &context), &mut exporter)?;
    let key = UnboundKey::new(algorithm, &key).map_err(|_| HpkeError::Key)?;
    Ok(Context {
        key: LessSafeKey::new(key),
        base_nonce,
        exporter,
        suite,
        seq: 0,
    })
}

impl Context {
    /// The nonce for the next message: `base_nonce XOR I2OSP(seq, Nn)`.
    fn nonce(&self) -> Nonce {
        let mut nonce = self.base_nonce;
        for (n, s) in nonce[NN - 8..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    fn advance(&mut self) -> Result<(), HpkeError> {
        self.seq = self.seq.checked_add(1).ok_or(HpkeError::MessageLimit)?;
        Ok(())
    }

    /// Encrypts `plaintext` with `aad`: the ciphertext and its tag.
    ///
    /// # Errors
    ///
    /// [`HpkeError::MessageLimit`] after 2^64 messages.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let mut out = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(self.nonce(), Aad::from(aad), &mut out)
            .map_err(|_| HpkeError::Key)?;
        self.advance()?;
        Ok(out)
    }

    /// Decrypts `ciphertext` with `aad`.
    ///
    /// # Errors
    ///
    /// [`HpkeError::Open`] when it does not authenticate.
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let mut out = ciphertext.to_vec();
        let len = self
            .key
            .open_in_place(self.nonce(), Aad::from(aad), &mut out)
            .map_err(|_| HpkeError::Open)?
            .len();
        out.truncate(len);
        self.advance()?;
        Ok(out)
    }

    /// `Export(exporter_context, L)`.
    ///
    /// # Errors
    ///
    /// [`HpkeError::Key`] for `L` over 255 * 32.
    pub fn export(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
        labeled_expand(&self.exporter, &self.suite, (b"sec", exporter_context), out)
    }
}

/// `SetupBaseS`: encapsulates to `public` and returns the encapsulation
/// and the sender's context.
///
/// # Errors
///
/// What the KEM refuses.
pub fn setup_sender<K: Kem>(
    public: &[u8],
    info: &[u8],
    aead: Aead,
) -> Result<(Vec<u8>, Context), HpkeError> {
    let (shared_secret, enc) = K::encap(public)?;
    Ok((enc, key_schedule(K::ID, aead, &shared_secret, info)?))
}

/// `SetupBaseR`, given the shared secret the recipient's private key
/// decapsulated.
///
/// # Errors
///
/// [`HpkeError::Key`] only for an AEAD key aws-lc-rs refuses.
pub fn setup_recipient(
    kem: u16,
    shared_secret: &[u8; 32],
    info: &[u8],
    aead: Aead,
) -> Result<Context, HpkeError> {
    key_schedule(kem, aead, shared_secret, info)
}

#[cfg(test)]
#[path = "hpke_tests.rs"]
mod tests;
