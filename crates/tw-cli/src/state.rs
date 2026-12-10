// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The gateway's `[state]` section: a store shared by several gateways
//! (ADR 0004), so a replay is caught whichever gateway it reaches and a
//! client's rate is counted once across them.
//!
//! ```toml
//! [state]                                  # optional; one gateway needs none
//! url = "rediss://valkey.internal:6380"    # redis:// or rediss:// (TLS 1.3)
//! password_env = "TUNNELWARD_STATE_PASSWORD"  # optional
//! ca = "valkey-ca.crt"                     # optional: roots for rediss://
//! gateways = 3                             # how many gateways share it
//! ```
//!
//! If the store fails, replay and idempotency checks refuse, and each
//! gateway rate-limits on its own at the limit divided by `gateways`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use tunnelward_gateway::{RedisState, SharedState};

use crate::config::{Problems, resolve};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Section {
    url: String,
    password_env: Option<String>,
    ca: Option<PathBuf>,
    gateways: Option<u32>,
}

/// A checked section: the store, and how many gateways share it.
pub(crate) struct Checked {
    pub(crate) state: Arc<dyn SharedState>,
    pub(crate) gateways: u32,
}

fn password(section: &Section) -> Result<Option<String>, String> {
    let Some(var) = &section.password_env else {
        return Ok(None);
    };
    match std::env::var(var) {
        Ok(value) if !value.is_empty() => Ok(Some(value)),
        _ => Err(format!("[state] password_env: {var} is not set")),
    }
}

/// Checks `section`; every problem goes to `problems`.
pub(crate) fn check(base: &Path, section: &Section, problems: &mut Problems) -> Option<Checked> {
    let gateways = section.gateways.unwrap_or(1);
    if gateways == 0 {
        problems.push("[state] gateways: give at least 1".into());
    }
    let password = password(section).map_err(|e| problems.push(e)).ok()?;
    let tls = section.url.starts_with("rediss://");
    let roots = if tls {
        crate::agents::system_roots(section.ca.as_ref().map(|ca| resolve(base, ca)))
            .map_err(|e| problems.push(format!("[state] ca: {e}")))
            .ok()?
    } else {
        Arc::new(tunnelward_crypto::rustls::RootCertStore::empty())
    };
    let store = RedisState::new(&section.url, password, roots)
        .map_err(|e| problems.push(format!("[state] url: {e}")))
        .ok()?;
    Some(Checked {
        state: Arc::new(store),
        gateways: gateways.max(1),
    })
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
