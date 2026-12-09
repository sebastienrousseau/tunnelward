// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! A policy bundle and its signed envelope (ADR 0012). The signature
//! covers the payload bytes exactly as sent, so nothing is canonicalised.

use serde::{Deserialize, Serialize};
use tunnelward_audit::{b64, key_id};
use tunnelward_crypto::composite::{self, SigningKey};

/// Longest envelope a gateway reads.
pub(crate) const MAX_ENVELOPE: usize = 1024 * 1024;

/// What a gateway applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bundle {
    /// Goes up by one with every publish, rollbacks included.
    pub(crate) version: u64,
    /// Milliseconds since 1970.
    pub(crate) issued_ms: u64,
    /// The operator token's subject.
    pub(crate) publisher: String,
    /// The policy file's TOML, as published.
    pub(crate) policy: String,
}

/// A bundle as stored and served.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    key: String,
    sig: String,
}

/// `bundle` signed with `key`, as the JSON text of its envelope.
pub(crate) fn seal(bundle: &Bundle, key: &SigningKey) -> Result<String, String> {
    let payload = serde_json::to_vec(bundle).map_err(|e| e.to_string())?;
    let sig = key.sign(&payload).map_err(|e| e.to_string())?;
    let envelope = Envelope {
        payload: b64::encode(&payload),
        key: key_id(&key.public_key()),
        sig: b64::encode(&sig),
    };
    serde_json::to_string(&envelope).map_err(|e| e.to_string())
}

/// The bundle in `envelope`, if its signature verifies under `public`.
pub(crate) fn open(envelope: &[u8], public: &[u8]) -> Result<Bundle, String> {
    let envelope: Envelope =
        serde_json::from_slice(envelope).map_err(|e| format!("not an envelope: {e}"))?;
    let payload = b64::decode(&envelope.payload).ok_or("the payload does not decode")?;
    let sig = b64::decode(&envelope.sig).ok_or("the signature does not decode")?;
    if !composite::verify(public, &payload, &sig) {
        return Err("the signature does not verify under the control's key".into());
    }
    serde_json::from_slice(&payload).map_err(|e| format!("not a bundle: {e}"))
}

#[cfg(test)]
#[path = "bundle_tests.rs"]
mod tests;
