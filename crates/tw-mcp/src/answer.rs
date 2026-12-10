// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Answers the connector signs (ADR 0023), so a gateway cannot change
//! one on its way to the agent unseen.
//!
//! A token is `<payload>.<signature>`, both unpadded base64url, the
//! shape of a receipt (ADR 0008) under its own label: the payload is
//! JSON naming the SHA-256 of the request body as the connector got it
//! and of the answer body as it sent it, and the signature a composite
//! ML-DSA-65 + Ed25519 one over `tunnelward answer v1\0` and the
//! payload's bytes. The agent hashes what it sent and what it got
//! ([`check`]): a gateway that changed either cannot sign a new token,
//! having no connector key.

use serde::{Deserialize, Serialize};
use tunnelward_crypto::composite;

use crate::blind::b64;

/// The header that carries the token.
pub const HEADER: &str = "tw-answer";
/// What a token's signature covers, before the payload.
const LABEL: &[u8] = b"tunnelward answer v1\0";
/// The token format version.
const VERSION: u8 = 1;
/// Longest token [`verify`] reads, in characters.
const MAX_LEN: usize = 16 * 1024;

/// What a token says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Answer {
    /// The format version, 1.
    pub v: u8,
    /// When it was signed, in milliseconds since 1970.
    pub issued: u64,
    /// The connector key's id ([`key_id`]).
    pub key: String,
    /// The gateway's id for the request, for correlation only: the
    /// gateway assigns it, so it proves nothing by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// SHA-256 of the request body the connector got, in hex.
    pub request_digest: String,
    /// SHA-256 of the answer body the connector sent, in hex.
    pub answer_digest: String,
    /// The answer's status.
    pub status: u16,
}

impl Answer {
    /// What the connector says of `answer`, sent with `status` to
    /// `request`. [`sign`] fills in the version, time and key.
    #[must_use]
    pub fn new(request_id: Option<String>, request: &[u8], answer: &[u8], status: u16) -> Self {
        Self {
            request_id,
            request_digest: digest(request),
            answer_digest: digest(answer),
            status,
            ..Self::default()
        }
    }
}

/// Why a token was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnswerError {
    /// Not two base64url parts, or too long.
    Malformed,
    /// The signature does not verify under the key.
    Signature,
    /// The payload is not a token of a known version.
    Payload,
    /// Signed by a key other than the one given.
    Key,
    /// The request body is not the one the connector got.
    Request,
    /// The answer body is not the one the connector sent.
    Answer,
    /// Signing failed.
    Sign(String),
}

impl core::fmt::Display for AnswerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "not an answer token",
            Self::Signature => "the signature does not verify under the connector's key",
            Self::Payload => "not an answer token of a known version",
            Self::Key => "signed by another key",
            Self::Request => "the request is not the one the connector got",
            Self::Answer => "the answer is not the one the connector sent",
            Self::Sign(why) => why,
        })
    }
}

impl std::error::Error for AnswerError {}

/// SHA-256 of `bytes`, in hex.
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    hex(&tunnelward_crypto::sha256(bytes))
}

/// A short name for a public key: the first 8 bytes of its SHA-256, in
/// hex, as receipts name theirs.
#[must_use]
pub fn key_id(public: &[u8]) -> String {
    hex(&tunnelward_crypto::sha256(public)[..8])
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The token for `answer`, signed by `key`, naming `key`'s id, now
/// unless `answer.issued` is set.
///
/// # Errors
///
/// [`AnswerError::Sign`] when signing fails.
pub fn sign(key: &composite::SigningKey, answer: &Answer) -> Result<String, AnswerError> {
    let mut answer = answer.clone();
    answer.v = VERSION;
    answer.key = key_id(&key.public_key());
    if answer.issued == 0 {
        answer.issued = now_ms();
    }
    let payload = serde_json::to_vec(&answer).map_err(|e| AnswerError::Sign(e.to_string()))?;
    let signature = key
        .sign(&[LABEL, &payload].concat())
        .map_err(|e| AnswerError::Sign(e.to_string()))?;
    Ok(format!(
        "{}.{}",
        b64::encode(&payload),
        b64::encode(&signature)
    ))
}

/// What `text` says, when the connector key `public` signed it.
///
/// # Errors
///
/// [`AnswerError::Malformed`], [`AnswerError::Signature`],
/// [`AnswerError::Payload`] or [`AnswerError::Key`].
pub fn verify(public: &[u8], text: &str) -> Result<Answer, AnswerError> {
    let text = text.trim();
    if text.len() > MAX_LEN {
        return Err(AnswerError::Malformed);
    }
    let (payload, signature) = text.split_once('.').ok_or(AnswerError::Malformed)?;
    let payload = b64::decode(payload).ok_or(AnswerError::Malformed)?;
    let signature = b64::decode(signature).ok_or(AnswerError::Malformed)?;
    if !composite::verify(public, &[LABEL, &payload].concat(), &signature) {
        return Err(AnswerError::Signature);
    }
    let answer: Answer = serde_json::from_slice(&payload).map_err(|_| AnswerError::Payload)?;
    if answer.v != VERSION {
        return Err(AnswerError::Payload);
    }
    if answer.key != key_id(public) {
        return Err(AnswerError::Key);
    }
    Ok(answer)
}

/// What `text` says, read without checking its signature: for a
/// gateway recording what it passed on, never for deciding anything.
#[must_use]
pub fn peek(text: &str) -> Option<Answer> {
    let text = text.trim();
    if text.len() > MAX_LEN {
        return None;
    }
    let payload = b64::decode(text.split_once('.')?.0)?;
    serde_json::from_slice(&payload).ok()
}

/// What `text` says, when the connector key `public` signed it over
/// exactly `request` and `answer`: what the agent sent and got.
///
/// # Errors
///
/// Those of [`verify`], then [`AnswerError::Request`] or
/// [`AnswerError::Answer`] when a body differs.
pub fn check(
    public: &[u8],
    text: &str,
    request: &[u8],
    answer: &[u8],
) -> Result<Answer, AnswerError> {
    let signed = verify(public, text)?;
    if signed.request_digest != digest(request) {
        return Err(AnswerError::Request);
    }
    if signed.answer_digest != digest(answer) {
        return Err(AnswerError::Answer);
    }
    Ok(signed)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
