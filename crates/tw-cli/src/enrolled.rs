// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! A connector whose SVID comes from an issuer: the gateway's enrolment,
//! where the first start redeems a one-time token, or a Vault or `OpenBao`
//! PKI role ([`crate::vault`]). The SVID and its key are kept in
//! `state_dir` (`svid.crt`, `svid.key`) so a restart needs no token.
//! Two thirds into each SVID's life the connector renews it with a new
//! key; a failed renewal is tried again every 30 s until it works.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::task::JoinHandle;
use tunnelward_crypto::rustls::RootCertStore;
use tunnelward_crypto::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tunnelward_crypto::{Identity, RotatingIdentity};
use tunnelward_gateway::{request_enrolment, request_renewal};
use tunnelward_identity::enrol;

use crate::svid::claims_its_certificate;

/// Where the token comes from when no `token_file` is set.
pub(crate) const TOKEN_ENV: &str = "TUNNELWARD_ENROL_TOKEN";
/// How long to wait before trying a failed renewal again.
const RETRY: Duration = Duration::from_secs(30);
/// The least time between renewals, whatever the SVID's lifetime.
const LEAST: u64 = 1;

/// Who issues the connector's SVIDs.
#[derive(Debug, Clone)]
pub(crate) enum Issuer {
    /// The gateway's enrolment.
    Gateway {
        /// The gateway's ingress, `https://host[:port]`.
        url: String,
        /// The one-time token's file; [`TOKEN_ENV`] when `None`.
        token_file: Option<PathBuf>,
    },
    /// A Vault or `OpenBao` PKI role.
    Vault(crate::vault::Vault),
}

/// Enrolment as the connector's file configures it.
#[derive(Debug, Clone)]
pub(crate) struct Enrol {
    /// Who issues the SVIDs.
    pub(crate) issuer: Issuer,
    /// Where the SVID and its key are kept.
    pub(crate) state_dir: PathBuf,
    /// Roots the issuer's certificate chains to.
    pub(crate) roots: Arc<RootCertStore>,
}

/// An SVID and its PKCS#8 key, both DER.
#[derive(Clone)]
struct Held {
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Held {
    fn identity(&self) -> Identity {
        Identity {
            chain: vec![CertificateDer::from(self.cert.clone())],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone())),
        }
    }

    /// When to renew: two thirds into the certificate's life.
    fn renew_at(&self) -> u64 {
        enrol::validity(&self.cert).map_or(0, |(from, until)| from + (until - from) * 2 / 3)
    }

    fn expired(&self, at: u64) -> bool {
        enrol::validity(&self.cert).is_none_or(|(_, until)| at >= until)
    }
}

/// The kept SVID and key, when both read and belong together.
fn load(dir: &Path) -> Option<Held> {
    use tunnelward_crypto::rustls::pki_types::pem::PemObject;
    let cert = crate::config::chain(&dir.join("svid.crt")).ok()?;
    let PrivateKeyDer::Pkcs8(key) = PrivateKeyDer::from_pem_file(dir.join("svid.key")).ok()? else {
        return None;
    };
    let held = Held {
        cert: cert.first()?.to_vec(),
        key: key.secret_pkcs8_der().to_vec(),
    };
    enrol::key_matches(&held.cert, &held.key).then_some(held)
}

/// Writes `text` to `path` through a temporary file, owner-only.
fn replace(path: &Path, text: &str) -> Result<(), String> {
    let temporary = path.with_extension("new");
    let _stale = std::fs::remove_file(&temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut file = options.open(&temporary).map_err(fail)?;
    std::io::Write::write_all(&mut file, text.as_bytes()).map_err(fail)?;
    std::fs::rename(&temporary, path).map_err(fail)
}

/// Keeps `held` in `dir`. A crash between the two writes leaves a pair
/// that does not match, which [`load`] treats as nothing kept.
fn save(dir: &Path, held: &Held) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    replace(&dir.join("svid.key"), &enrol::pem("PRIVATE KEY", &held.key))?;
    replace(
        &dir.join("svid.crt"),
        &enrol::pem("CERTIFICATE", &held.cert),
    )
}

fn token(token_file: Option<&PathBuf>) -> Result<String, String> {
    let text = match token_file {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?
        }
        None => std::env::var(TOKEN_ENV)
            .map_err(|_| format!("no enrolment token: set token_file or {TOKEN_ENV}"))?,
    };
    Ok(text.trim().to_owned())
}

/// A new SVID with a new key, for a connector holding none.
async fn issue(enrol: &Enrol, spiffe_id: &str) -> Result<Held, String> {
    let key = enrol::new_key().map_err(|e| e.to_string())?;
    let roots = enrol.roots.clone();
    let cert = match &enrol.issuer {
        Issuer::Gateway { url, token_file } => {
            request_enrolment(url, &token(token_file.as_ref())?, &key, roots)
                .await
                .map_err(|e| format!("enrolment: {e}"))?
        }
        Issuer::Vault(vault) => crate::vault::sign(vault, &key, spiffe_id, roots).await?,
    };
    Ok(Held { cert, key })
}

/// `held` renewed with a new key. Vault signs as at first; the gateway
/// asks for proof of the current key.
async fn renew(enrol: &Enrol, spiffe_id: &str, held: &Held) -> Result<Held, String> {
    let Issuer::Gateway { url, .. } = &enrol.issuer else {
        return issue(enrol, spiffe_id).await;
    };
    let key = enrol::new_key().map_err(|e| e.to_string())?;
    let cert = request_renewal(url, (&held.cert, &held.key), &key, enrol.roots.clone())
        .await
        .map_err(|e| format!("renewal: {e}"))?;
    Ok(Held { cert, key })
}

/// The kept SVID, when it is for `spiffe_id` and not expired.
fn kept(enrol: &Enrol, spiffe_id: &str) -> Option<Held> {
    load(&enrol.state_dir)
        .filter(|h| !h.expired(now()) && claims_its_certificate(&h.identity(), spiffe_id).is_ok())
}

/// The SVID to start with: the kept one, renewed if due; else a new one
/// from the token.
async fn first(enrol: &Enrol, spiffe_id: &str) -> Result<Held, String> {
    let held = match kept(enrol, spiffe_id) {
        Some(held) if now() < held.renew_at() => return Ok(held),
        Some(held) => match renew(enrol, spiffe_id, &held).await {
            Ok(next) => next,
            Err(e) => {
                println!("tunnelward connector: {e}; using the kept SVID meanwhile");
                return Ok(held);
            }
        },
        None => issue(enrol, spiffe_id).await?,
    };
    claims_its_certificate(&held.identity(), spiffe_id)?;
    save(&enrol.state_dir, &held)?;
    Ok(held)
}

/// The first SVID, and a task that renews it until aborted.
pub(crate) async fn start(
    enrol: Enrol,
    spiffe_id: String,
) -> Result<(Arc<RotatingIdentity>, JoinHandle<()>), String> {
    let held = first(&enrol, &spiffe_id).await?;
    let rotating =
        RotatingIdentity::new(held.identity()).map_err(|e| format!("[identity]: {e}"))?;
    let keeper = tokio::spawn(keep(enrol, spiffe_id, held, rotating.clone()));
    Ok((rotating, keeper))
}

/// Renews `held` when due, for ever.
async fn keep(enrol: Enrol, spiffe_id: String, mut held: Held, rotating: Arc<RotatingIdentity>) {
    loop {
        let wait = held.renew_at().saturating_sub(now()).max(LEAST);
        tokio::time::sleep(Duration::from_secs(wait)).await;
        match renew_and_apply(&enrol, &spiffe_id, &held, &rotating).await {
            Ok(next) => held = next,
            Err(e) => {
                println!("tunnelward connector: {e}; trying again in {RETRY:?}");
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}

async fn renew_and_apply(
    enrol: &Enrol,
    spiffe_id: &str,
    held: &Held,
    rotating: &RotatingIdentity,
) -> Result<Held, String> {
    let next = renew(enrol, spiffe_id, held).await?;
    let id = next.identity();
    claims_its_certificate(&id, spiffe_id)?;
    save(&enrol.state_dir, &next)?;
    rotating.set(id).map_err(|e| e.to_string())?;
    println!("tunnelward connector: SVID for {spiffe_id} renewed");
    Ok(next)
}

#[cfg(test)]
#[path = "enrolled_tests.rs"]
mod tests;
