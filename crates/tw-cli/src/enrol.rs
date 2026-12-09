// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The gateway's `[enrolment]` section and the `tunnelward enrol`
//! commands: make the enrolment CA, issue a one-time token for a SPIFFE
//! ID, revoke an identity.
//!
//! ```toml
//! [enrolment]                   # optional: connectors with no SVID enrol
//! ca_cert = "enrol-ca.crt"      # PEM, from `tunnelward enrol ca`
//! ca_key = "enrol-ca.key"       # PEM PKCS#8 (ECDSA P-256)
//! tokens = "enrolment"          # the token store, a directory
//! svid_ttl_secs = 3600          # how long an issued SVID lasts
//! ```
//!
//! The connector listener trusts `ca_cert` as well as `[tls] client_ca`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use tunnelward_crypto::rustls::pki_types::pem::PemObject;
use tunnelward_crypto::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tunnelward_gateway::{Enrolment, Tokens};
use tunnelward_identity::enrol::{self, Ca};

use crate::config::{Problems, chain, resolve};

/// Shortest and longest SVID lifetime the section accepts.
const TTL_RANGE: std::ops::RangeInclusive<u64> = 300..=7 * 86_400;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Section {
    ca_cert: PathBuf,
    ca_key: PathBuf,
    tokens: PathBuf,
    svid_ttl_secs: Option<u64>,
}

impl Section {
    /// The token store, relative to the file's directory `base`.
    pub(crate) fn tokens(&self, base: &Path) -> Tokens {
        Tokens::new(resolve(base, &self.tokens))
    }
}

/// A checked section: the enrolment, and its CA for the connector
/// listener to trust.
pub(crate) struct Checked {
    pub(crate) enrolment: Arc<Enrolment>,
    pub(crate) ca: CertificateDer<'static>,
}

fn load_ca(base: &Path, section: &Section) -> Result<Ca, String> {
    let cert_path = resolve(base, &section.ca_cert);
    let [cert] = chain(&cert_path)?.try_into().map_err(|_| {
        format!(
            "[enrolment] ca_cert {}: give exactly one certificate",
            cert_path.display()
        )
    })?;
    let key_path = resolve(base, &section.ca_key);
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|e| format!("[enrolment] ca_key {}: {e}", key_path.display()))?;
    Ca::load(cert.as_ref(), key.secret_der()).map_err(|e| format!("[enrolment]: {e}"))
}

/// Checks `section`; every problem goes to `problems`.
pub(crate) fn check(base: &Path, section: &Section, problems: &mut Problems) -> Option<Checked> {
    let ttl = section.svid_ttl_secs.unwrap_or(3600);
    if !TTL_RANGE.contains(&ttl) {
        problems.push(format!(
            "[enrolment] svid_ttl_secs {ttl}: give {} to {}",
            TTL_RANGE.start(),
            TTL_RANGE.end()
        ));
    }
    let ca = load_ca(base, section).map_err(|e| problems.push(e)).ok()?;
    let cert = CertificateDer::from(ca.certificate().to_vec());
    let enrolment = Enrolment::new(ca, section.tokens(base), Duration::from_secs(ttl))
        .map_err(|e| problems.push(format!("[enrolment]: {e}")))
        .ok()?;
    Some(Checked {
        enrolment: Arc::new(enrolment),
        ca: cert,
    })
}

/// Writes `text` to a new file `path`, readable by its owner only.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// `tunnelward enrol ca`: a new enrolment CA named `name`, valid for
/// `days`, written to `cert` and `key` (neither may exist).
pub(crate) fn make_ca(cert: &Path, key: &Path, name: &str, days: u64) -> Result<(), String> {
    let lifetime = Duration::from_secs(days * 86_400);
    let (der, pkcs8) =
        Ca::generate(name, lifetime, SystemTime::now()).map_err(|e| e.to_string())?;
    write_private(key, &enrol::pem("PRIVATE KEY", &pkcs8))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = options
        .open(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    std::io::Write::write_all(&mut file, enrol::pem("CERTIFICATE", &der).as_bytes())
        .map_err(|e| format!("{}: {e}", cert.display()))
}

/// The token store named by the gateway file at `config`.
pub(crate) fn store(config: &Path) -> Result<Tokens, String> {
    let file = crate::config::load(config)?;
    let base = config.parent().unwrap_or_else(|| Path::new("."));
    file.enrolment(base)
        .ok_or_else(|| format!("{}: no [enrolment] section", config.display()))
}

/// `tunnelward enrol token`: a one-time token for `spiffe_id`.
pub(crate) fn token(config: &Path, spiffe_id: &str, ttl: Duration) -> Result<String, String> {
    store(config)?
        .issue(spiffe_id, ttl, SystemTime::now())
        .map_err(|e| e.to_string())
}

/// `tunnelward enrol revoke`: stops `spiffe_id`'s renewals.
pub(crate) fn revoke(config: &Path, spiffe_id: &str) -> Result<bool, String> {
    store(config)?.revoke(spiffe_id).map_err(|e| e.to_string())
}

#[cfg(test)]
#[path = "enrol_tests.rs"]
mod tests;
