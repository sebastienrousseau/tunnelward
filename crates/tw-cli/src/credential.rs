// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `[target.credential]`: the credential the connector holds for its
//! HTTP target (ADR 0022), so agents never do. It is set on every
//! request to the target, replacing any copy the agent sent.
//!
//! ```toml
//! [target.credential]
//! header = "authorization"          # default
//! prefix = "Bearer "                # optional, put before the value
//! file = "downstream.token"         # or [target.credential.vault]
//! refresh_secs = 60                 # read again this often (default)
//!
//! # [target.credential.vault]       # a KV version 2 secret in Vault or
//! # addr = "https://vault.example:8200"   # OpenBao
//! # mount = "secret"                # default
//! # path = "payments/api"
//! # field = "token"
//! # token_file = "vault.token"      # VAULT_TOKEN if no file;
//! #                                 # optional: namespace, ca
//! ```
//!
//! The value is read at start, and the connector does not start without
//! one; then again every `refresh_secs`, keeping the last good value
//! when a read fails. No message ever holds the value.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hyper::http::{HeaderName, HeaderValue};
use serde::Deserialize;
use tokio::sync::watch;
use tunnelward_connector::Credential;
use tunnelward_crypto::rustls::RootCertStore;

use crate::config::resolve;

/// Largest Vault answer read, in bytes.
const LIMIT: usize = 64 * 1024;

/// `[target.credential]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialPart {
    header: Option<String>,
    #[serde(default)]
    prefix: String,
    file: Option<PathBuf>,
    vault: Option<VaultPart>,
    refresh_secs: Option<u64>,
}

/// `[target.credential.vault]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultPart {
    addr: String,
    mount: Option<String>,
    path: String,
    field: String,
    token_file: Option<PathBuf>,
    namespace: Option<String>,
    ca: Option<PathBuf>,
}

/// Where the value comes from, checked.
#[derive(Debug, Clone)]
pub(crate) struct Source {
    header: HeaderName,
    prefix: String,
    from: From,
    every: Duration,
}

#[derive(Debug, Clone)]
enum From {
    File(PathBuf),
    Vault(Arc<Secret>),
}

/// A KV version 2 secret's field.
#[derive(Debug)]
struct Secret {
    url: String,
    field: String,
    token_file: Option<PathBuf>,
    namespace: Option<String>,
    roots: Arc<RootCertStore>,
}

/// `[target.credential]`, checked against the connector file's
/// directory `base`.
pub(crate) fn check(base: &Path, part: &CredentialPart) -> Result<Source, String> {
    let at = "[target.credential]";
    let name = part.header.as_deref().unwrap_or("authorization");
    let header = HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
        .map_err(|_| format!("{at} header {name:?}: not a header name"))?;
    let from = match (&part.file, &part.vault) {
        (Some(file), None) => From::File(resolve(base, file)),
        (None, Some(vault)) => From::Vault(Arc::new(secret(base, vault)?)),
        _ => {
            return Err(format!(
                "{at}: give file or [target.credential.vault], not both"
            ));
        }
    };
    let secs = part.refresh_secs.unwrap_or(60);
    if secs == 0 {
        return Err(format!("{at} refresh_secs: give at least 1"));
    }
    Ok(Source {
        header,
        prefix: part.prefix.clone(),
        from,
        every: Duration::from_secs(secs),
    })
}

fn secret(base: &Path, part: &VaultPart) -> Result<Secret, String> {
    let at = "[target.credential.vault]";
    if !part.addr.starts_with("https://") {
        return Err(format!("{at} addr {:?}: give an https:// URL", part.addr));
    }
    let roots = crate::agents::system_roots(part.ca.as_ref().map(|ca| resolve(base, ca)))
        .map_err(|e| format!("{at} ca: {e}"))?;
    let mount = part.mount.as_deref().unwrap_or("secret");
    let url = format!(
        "{}/v1/{}/data/{}",
        part.addr.trim_end_matches('/'),
        mount.trim_matches('/'),
        part.path.trim_matches('/')
    );
    Ok(Secret {
        url,
        field: part.field.clone(),
        token_file: part.token_file.as_ref().map(|t| resolve(base, t)),
        namespace: part.namespace.clone(),
        roots,
    })
}

/// [`start`] for a source, if there is one.
///
/// # Errors
///
/// As [`start`].
pub(crate) async fn start_any(source: Option<Source>) -> Result<Option<Credential>, String> {
    match source {
        Some(source) => start(source).await.map(Some),
        None => Ok(None),
    }
}

/// The credential, read now and then kept fresh in the background.
///
/// # Errors
///
/// The first read failing: the connector does not start without one.
pub(crate) async fn start(source: Source) -> Result<Credential, String> {
    let first = read(&source).await?;
    let (sender, value) = watch::channel(first);
    let header = source.header.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(source.every).await;
            match read(&source).await {
                Ok(fresh) => {
                    sender.send_if_modified(|v| replace(v, fresh));
                }
                Err(e) => eprintln!(
                    "tunnelward connector: warning: [target.credential]: {e}; keeping the last value"
                ),
            }
        }
    });
    Ok(Credential::new(header, value))
}

fn replace(current: &mut HeaderValue, fresh: HeaderValue) -> bool {
    let changed = *current != fresh;
    *current = fresh;
    changed
}

/// The header's value now: the prefix, then the file's or the secret's
/// text.
async fn read(source: &Source) -> Result<HeaderValue, String> {
    let text = match &source.from {
        From::File(path) => read_file(path.clone()).await?,
        From::Vault(secret) => fetch(secret).await?,
    };
    let value = format!("{}{}", source.prefix, text.trim());
    HeaderValue::from_str(&value).map_err(|_| "the value is not a valid header value".to_owned())
}

/// The file's text, read on a blocking thread.
async fn read_file(path: PathBuf) -> Result<String, String> {
    let shown = path.display().to_string();
    tokio::task::spawn_blocking(move || std::fs::read_to_string(path))
        .await
        .map_err(|_| format!("{shown}: the read stopped"))?
        .map_err(|e| format!("{shown}: {}", e.kind()))
}

/// The secret's field, from Vault or `OpenBao`.
async fn fetch(secret: &Secret) -> Result<String, String> {
    let token = crate::vault::token(secret.token_file.as_deref())?;
    let mut headers = vec![("x-vault-token", token)];
    if let Some(namespace) = &secret.namespace {
        headers.push(("x-vault-namespace", namespace.clone()));
    }
    let roots = secret.roots.clone();
    let answer = tunnelward_gateway::https_get_with(&secret.url, &headers, roots, LIMIT)
        .await
        .map_err(|e| format!("Vault: {e}"))?;
    field(&answer, &secret.field)
}

/// `data.data.<field>` of a KV version 2 answer, a string.
fn field(answer: &[u8], field: &str) -> Result<String, String> {
    let json: serde_json::Value =
        serde_json::from_slice(answer).map_err(|_| "Vault: the answer is not JSON".to_owned())?;
    json["data"]["data"][field]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("Vault: the secret has no string field {field:?}"))
}

#[cfg(test)]
#[path = "credential_tests.rs"]
mod tests;
