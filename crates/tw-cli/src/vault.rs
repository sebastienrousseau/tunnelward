// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! A connector SVID from a Vault or `OpenBao` PKI secrets engine: the
//! connector makes the key and sends a signing request to
//! `POST /v1/<mount>/sign/<role>` with the SPIFFE ID as its URI SAN, so
//! the private key never leaves the connector. The token comes from a
//! file (a Vault Agent sink, renewed by the agent) read at every
//! signing, or from `VAULT_TOKEN`.
//!
//! The role must take the SAN from the request's parameters, not from
//! the signing request, which carries none: `use_csr_sans=false`, with
//! `allowed_uri_sans` limited to the trust domain and `require_cn=false`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use tunnelward_crypto::rustls::RootCertStore;
use tunnelward_crypto::rustls::pki_types::CertificateDer;
use tunnelward_crypto::rustls::pki_types::pem::PemObject;
use tunnelward_gateway::https_post_with;
use tunnelward_identity::enrol;

use crate::config::resolve;

/// Where the token comes from when no `token_file` is set.
pub(crate) const TOKEN_ENV: &str = "VAULT_TOKEN";
/// Largest answer read, in bytes: a certificate and its CA chain.
const LIMIT: usize = 64 * 1024;

/// A PKI role that signs the connector's requests.
#[derive(Debug, Clone)]
pub(crate) struct Vault {
    /// The server, `https://host[:port]`.
    pub(crate) addr: String,
    /// Where the PKI engine is mounted, `pki` by default.
    pub(crate) mount: String,
    /// The role that signs.
    pub(crate) role: String,
    /// The token's file; [`TOKEN_ENV`] when `None`.
    pub(crate) token_file: Option<PathBuf>,
    /// A Vault Enterprise namespace, sent as `X-Vault-Namespace`.
    pub(crate) namespace: Option<String>,
    /// The lifetime asked for, such as `1h`; the role's default when
    /// `None`.
    pub(crate) ttl: Option<String>,
}

#[derive(Deserialize)]
struct Answer {
    data: Signed,
}

#[derive(Deserialize)]
struct Signed {
    certificate: String,
}

/// The Vault token: the file's contents, read now (a Vault Agent sink
/// renews it), or [`TOKEN_ENV`] when there is no file.
pub(crate) fn token(token_file: Option<&Path>) -> Result<String, String> {
    let text = match token_file {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?
        }
        None => std::env::var(TOKEN_ENV)
            .map_err(|_| format!("no Vault token: set token_file or {TOKEN_ENV}"))?,
    };
    Ok(text.trim().to_owned())
}

/// The JSON body asking `vault` to sign `csr` (DER) for `spiffe_id`.
fn body(vault: &Vault, csr: &[u8], spiffe_id: &str) -> Result<Vec<u8>, String> {
    let mut body = serde_json::json!({
        "csr": enrol::pem("CERTIFICATE REQUEST", csr),
        "uri_sans": spiffe_id,
        "format": "pem",
    });
    if let Some(ttl) = &vault.ttl {
        body["ttl"] = ttl.as_str().into();
    }
    serde_json::to_vec(&body).map_err(|e| e.to_string())
}

/// The leaf certificate, DER, in Vault's answer.
fn leaf(answer: &[u8]) -> Result<Vec<u8>, String> {
    let answer: Answer =
        serde_json::from_slice(answer).map_err(|e| format!("Vault's answer: {e}"))?;
    CertificateDer::from_pem_slice(answer.data.certificate.as_bytes())
        .map(|c| c.to_vec())
        .map_err(|e| format!("Vault's certificate: {e}"))
}

/// An SVID for `spiffe_id` and the PKCS#8 key `key`, signed by `vault`'s
/// role, DER.
///
/// # Errors
///
/// No token, the request failing (Vault's own reason comes with a
/// refusal), or an answer that holds no certificate.
pub(crate) async fn sign(
    vault: &Vault,
    key: &[u8],
    spiffe_id: &str,
    roots: Arc<RootCertStore>,
) -> Result<Vec<u8>, String> {
    let csr = enrol::request(key).map_err(|e| e.to_string())?;
    let url = format!(
        "{}/v1/{}/sign/{}",
        vault.addr.trim_end_matches('/'),
        vault.mount.trim_matches('/'),
        vault.role
    );
    let mut headers = vec![("x-vault-token", token(vault.token_file.as_deref())?)];
    if let Some(namespace) = &vault.namespace {
        headers.push(("x-vault-namespace", namespace.clone()));
    }
    let answer = https_post_with(&url, body(vault, &csr, spiffe_id)?, &headers, roots, LIMIT)
        .await
        .map_err(|e| format!("Vault: {e}"))?;
    leaf(&answer)
}

/// `[identity.vault]`: SVIDs signed by a Vault or `OpenBao` PKI role.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultPart {
    addr: String,
    #[serde(default = "pki_mount")]
    mount: String,
    role: String,
    token_file: Option<PathBuf>,
    namespace: Option<String>,
    ttl: Option<String>,
    state_dir: PathBuf,
    ca: Option<PathBuf>,
}

fn pki_mount() -> String {
    "pki".into()
}

/// `[identity.vault]`, checked, as the enrolment runner's issuer.
pub(crate) fn issuer(base: &Path, part: &VaultPart) -> Result<crate::enrolled::Enrol, String> {
    if !part.addr.starts_with("https://") {
        return Err(format!(
            "[identity.vault] addr {:?}: give an https:// URL",
            part.addr
        ));
    }
    let roots = crate::agents::system_roots(part.ca.as_ref().map(|ca| resolve(base, ca)))
        .map_err(|e| format!("[identity.vault] ca: {e}"))?;
    let vault = Vault {
        addr: part.addr.clone(),
        mount: part.mount.clone(),
        role: part.role.clone(),
        token_file: part.token_file.as_ref().map(|t| resolve(base, t)),
        namespace: part.namespace.clone(),
        ttl: part.ttl.clone(),
    };
    Ok(crate::enrolled::Enrol {
        issuer: crate::enrolled::Issuer::Vault(vault),
        state_dir: resolve(base, &part.state_dir),
        roots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> Vault {
        Vault {
            addr: "https://vault.example:8200".into(),
            mount: "pki".into(),
            role: "connector".into(),
            token_file: None,
            namespace: None,
            ttl: Some("1h".into()),
        }
    }

    #[test]
    fn the_request_names_the_spiffe_id_and_carries_a_pem_csr()
    -> Result<(), Box<dyn std::error::Error>> {
        let csr = enrol::request(&enrol::new_key()?)?;
        let body: serde_json::Value =
            serde_json::from_slice(&body(&vault(), &csr, "spiffe://example.org/c")?)?;
        assert_eq!(body["uri_sans"], "spiffe://example.org/c");
        assert_eq!(body["ttl"], "1h");
        let pem = body["csr"].as_str().ok_or("no csr")?;
        assert!(
            pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"),
            "{pem}"
        );
        Ok(())
    }

    #[test]
    fn the_leaf_is_read_from_the_answer() -> Result<(), Box<dyn std::error::Error>> {
        let (cert, _) = tunnelward_testpki::CONNECTOR;
        let answer = serde_json::json!({"data": {
            "certificate": enrol::pem("CERTIFICATE", cert),
            "issuing_ca": "ignored",
        }});
        assert_eq!(leaf(&serde_json::to_vec(&answer)?)?, cert);
        let refusal = br#"{"errors":["permission denied"]}"#;
        assert!(leaf(refusal).is_err());
        Ok(())
    }
}
