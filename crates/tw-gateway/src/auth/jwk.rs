// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! JSON Web Keys (RFC 7517, 7518, 8037) and the JWS algorithms the
//! gateway accepts: ES256, RS256, PS256 and `EdDSA` (Ed25519). Symmetric
//! keys and `none` are never accepted.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256,
    RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::Deserialize;

use super::b64;

/// A JWS algorithm the gateway verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    Es256,
    Rs256,
    Ps256,
    EdDsa,
}

impl Alg {
    /// The algorithm named `name` in a JWS header, if accepted.
    pub(crate) fn named(name: &str) -> Option<Self> {
        match name {
            "ES256" => Some(Self::Es256),
            "RS256" => Some(Self::Rs256),
            "PS256" => Some(Self::Ps256),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }
}

/// A public key's material.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Material {
    /// P-256, as the uncompressed point `04 || x || y`.
    P256(Vec<u8>),
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ed25519(Vec<u8>),
}

impl Material {
    /// An RSA key from its modulus and exponent. Leading zero bytes are
    /// dropped: RFC 7518 forbids them, some issuers send them anyway, and
    /// the verifier refuses them.
    fn rsa(n: &[u8], e: &[u8]) -> Self {
        let trim = |b: &[u8]| b[b.iter().take_while(|&&x| x == 0).count()..].to_vec();
        Self::Rsa {
            n: trim(n),
            e: trim(e),
        }
    }
}

/// One verification key from a JWK Set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Key {
    pub(crate) kid: Option<String>,
    /// The key's own `alg`, when it names one.
    alg: Option<String>,
    material: Material,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<serde_json::Value>,
}

/// The verification keys in the JWK Set `json`. Keys for encryption, of
/// a type or curve not accepted, or that do not parse are skipped, as
/// RFC 7517 section 5 allows; `None` if `json` is not a JWK Set.
pub(crate) fn parse_set(json: &[u8]) -> Option<Vec<Key>> {
    let set: JwkSet = serde_json::from_slice(json).ok()?;
    Some(
        set.keys
            .into_iter()
            .filter_map(|v| serde_json::from_value::<Jwk>(v).ok())
            .filter_map(key)
            .collect(),
    )
}

/// One public JWK, as a `DPoP` proof carries it in its header. `None` for
/// a key with any private part, or of a type not accepted.
pub(crate) fn parse_public(value: &serde_json::Value) -> Option<Key> {
    const PRIVATE: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];
    if PRIVATE.iter().any(|f| value.get(f).is_some()) {
        return None;
    }
    key(serde_json::from_value(value.clone()).ok()?)
}

fn key(jwk: Jwk) -> Option<Key> {
    if jwk.usage.as_deref().is_some_and(|u| u != "sig") {
        return None;
    }
    let material = material(&jwk)?;
    Some(Key {
        kid: jwk.kid,
        alg: jwk.alg,
        material,
    })
}

/// A JWK's public key, for the types and curves accepted.
fn material(jwk: &Jwk) -> Option<Material> {
    match (jwk.kty.as_str(), jwk.crv.as_deref()) {
        ("EC", Some("P-256")) => p256(jwk),
        ("RSA", _) => rsa(jwk),
        ("OKP", Some("Ed25519")) => decode(jwk.x.as_ref()).map(Material::Ed25519),
        _ => None,
    }
}

fn decode(field: Option<&String>) -> Option<Vec<u8>> {
    field.and_then(|f| b64::decode(f))
}

fn rsa(jwk: &Jwk) -> Option<Material> {
    Some(Material::rsa(
        &decode(jwk.n.as_ref())?,
        &decode(jwk.e.as_ref())?,
    ))
}

/// A P-256 point from its coordinates, 32 bytes each.
fn p256(jwk: &Jwk) -> Option<Material> {
    let (x, y) = (decode(jwk.x.as_ref())?, decode(jwk.y.as_ref())?);
    (x.len() == 32 && y.len() == 32).then(|| Material::P256([&[4][..], &x, &y].concat()))
}

impl Key {
    /// The RFC 7638 thumbprint of an Ed25519 key (RFC 8037 A.3): what
    /// Web Bot Auth uses as its `keyid`. `None` for other keys.
    pub(crate) fn ed25519_thumbprint(&self) -> Option<String> {
        matches!(self.material, Material::Ed25519(_)).then(|| self.thumbprint())
    }

    /// The RFC 7638 SHA-256 thumbprint: the required members in
    /// lexicographic order, no spaces. `DPoP` binds a token to it (`jkt`).
    pub(crate) fn thumbprint(&self) -> String {
        let canonical = match &self.material {
            Material::P256(point) => format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                b64::encode(&point[1..33]),
                b64::encode(&point[33..])
            ),
            Material::Rsa { n, e } => format!(
                r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
                b64::encode(e),
                b64::encode(n)
            ),
            Material::Ed25519(x) => {
                format!(
                    r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
                    b64::encode(x)
                )
            }
        };
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canonical.as_bytes());
        b64::encode(digest.as_ref())
    }

    /// Whether this key may verify a signature made with `alg`.
    pub(crate) fn fits(&self, alg: Alg, name: &str) -> bool {
        let kind = matches!(
            (alg, &self.material),
            (Alg::Es256, Material::P256(_))
                | (Alg::Rs256 | Alg::Ps256, Material::Rsa { .. })
                | (Alg::EdDsa, Material::Ed25519(_))
        );
        kind && self.alg.as_deref().is_none_or(|a| a == name)
    }

    /// Whether `signature` over `message` verifies with this key and `alg`.
    pub(crate) fn verifies(&self, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
        match (&self.material, alg) {
            (Material::P256(point), Alg::Es256) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, signature)
                    .is_ok()
            }
            (Material::Ed25519(x), Alg::EdDsa) => UnparsedPublicKey::new(&ED25519, x)
                .verify(message, signature)
                .is_ok(),
            (Material::Rsa { n, e }, Alg::Rs256 | Alg::Ps256) => {
                let params = if alg == Alg::Rs256 {
                    &RSA_PKCS1_2048_8192_SHA256
                } else {
                    &RSA_PSS_2048_8192_SHA256
                };
                RsaPublicKeyComponents { n, e }
                    .verify(params, message, signature)
                    .is_ok()
            }
            _ => false,
        }
    }
}

#[cfg(test)]
#[path = "jwk_tests.rs"]
mod tests;
