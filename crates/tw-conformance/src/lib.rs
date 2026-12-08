// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tunnelward conformance kit 1.0: protocol checks anyone can run
//! against a gateway, to show it speaks `tw/1` as Tunnelward's gateway
//! does and refuses what it must refuse.
//!
//! The checks connect as a connector with the identity given (an
//! X.509-SVID the gateway trusts) and need nothing else from the
//! gateway's operator. Each has a permanent id ([`CHECKS`]):
//!
//! | Id | Check | The gateway must |
//! | :--- | :--- | :--- |
//! | `TWC-001` | `alpn` | refuse a connection that does not offer `tw/1` |
//! | `TWC-002` | `malformed` | answer bytes that are not a frame with `Reject` `Malformed` |
//! | `TWC-003` | `oversized` | answer a length prefix over its limit before reading the body |
//! | `TWC-004` | `version` | answer an unknown protocol version with `UnsupportedVersion` |
//! | `TWC-005` | `identity` | answer a SPIFFE ID that is not the certificate's with `IdentityMismatch` |
//! | `TWC-006` | `register` | accept a valid registration, then open HTTP/2 as the client |
//!
//! A [`Report`] is JSON in the format [`FORMAT`]; `docs/conformance.md`
//! states what stays stable. `tunnelward conformance` runs the kit from
//! the command line.

mod checks;

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tunnelward_crypto::rustls::pki_types::ServerName;
use tunnelward_crypto::rustls::{ClientConfig, RootCertStore};
use tunnelward_crypto::{Identity, KeyExchange, client_config};
use tunnelward_proto::{ALPN, Limits};

/// The version of the checks: a report passes conformance 1.0 when
/// every check in [`CHECKS`] passes.
pub const SPEC: &str = "1.0";
/// The report's JSON format.
pub const FORMAT: &str = "tunnelward-conformance/1";

/// One check of the kit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Check {
    /// Its permanent id, such as `TWC-002`: never renumbered or reused.
    pub id: &'static str,
    /// Its short name, such as `malformed`.
    pub name: &'static str,
    /// What the gateway must do to pass it.
    pub requirement: &'static str,
}

/// Every check, in the order [`run`] runs them.
pub const CHECKS: [Check; 6] = [
    Check {
        id: "TWC-001",
        name: "alpn",
        requirement: "refuse a connection that does not offer tw/1",
    },
    Check {
        id: "TWC-002",
        name: "malformed",
        requirement: "answer bytes that are not a frame with Reject Malformed",
    },
    Check {
        id: "TWC-003",
        name: "oversized",
        requirement: "answer a length prefix over its limit before reading the body",
    },
    Check {
        id: "TWC-004",
        name: "version",
        requirement: "answer an unknown protocol version with Reject UnsupportedVersion",
    },
    Check {
        id: "TWC-005",
        name: "identity",
        requirement: "answer a SPIFFE ID that is not the certificate's with Reject IdentityMismatch",
    },
    Check {
        id: "TWC-006",
        name: "register",
        requirement: "accept a valid registration, then open HTTP/2 as the client",
    },
];

/// The check named `name`.
pub(crate) fn check(name: &str) -> Check {
    CHECKS
        .into_iter()
        .find(|c| c.name == name)
        .unwrap_or(Check {
            id: "TWC-000",
            name: "unknown",
            requirement: "",
        })
}

/// The gateway the checks run against, and who they connect as.
#[derive(Clone)]
pub struct Target {
    addr: String,
    server_name: ServerName<'static>,
    /// TLS offering `tw/1`.
    tw: Arc<ClientConfig>,
    /// TLS offering only `h2`.
    other: Arc<ClientConfig>,
    spiffe_id: String,
    route: String,
    timeout: Duration,
    limits: Limits,
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("addr", &self.addr)
            .field("spiffe_id", &self.spiffe_id)
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl Target {
    /// The gateway at `addr` (`host:port`), whose certificate names
    /// `server_name` and chains to `roots`, reached as `spiffe_id`, the
    /// SPIFFE ID in `identity`'s certificate. The `register` check claims
    /// the route `conformance`, and every check waits at most 5 s.
    ///
    /// # Errors
    ///
    /// The server name or the TLS configuration is not usable.
    pub fn new(
        addr: impl Into<String>,
        server_name: &str,
        roots: &Arc<RootCertStore>,
        identity: &Identity,
        spiffe_id: impl Into<String>,
    ) -> Result<Self, String> {
        let tls = |alpn: &[&[u8]]| {
            let id = Identity {
                chain: identity.chain.clone(),
                key: identity.key.clone_key(),
            };
            client_config(roots.clone(), Some(id), KeyExchange::default(), alpn)
                .map(Arc::new)
                .map_err(|e| format!("TLS: {e}"))
        };
        Ok(Self {
            addr: addr.into(),
            server_name: ServerName::try_from(server_name.to_owned())
                .map_err(|e| format!("server name {server_name:?}: {e}"))?,
            tw: tls(&[ALPN])?,
            other: tls(&[b"h2"])?,
            spiffe_id: spiffe_id.into(),
            route: "conformance".into(),
            timeout: Duration::from_secs(5),
            limits: Limits::default(),
        })
    }

    /// The same target, registering `route` in the `register` check.
    #[must_use]
    pub fn with_route(mut self, route: impl Into<String>) -> Self {
        self.route = route.into();
        self
    }

    /// The same target, waiting at most `timeout` for each answer.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// How one check went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Outcome {
    /// The check's permanent id, such as `TWC-002`.
    pub id: &'static str,
    /// The check's name, such as `malformed`.
    pub check: &'static str,
    /// What the gateway must do to pass.
    pub requirement: &'static str,
    /// Whether the gateway did what it must.
    pub passed: bool,
    /// What the gateway did.
    pub detail: String,
}

/// What the checks ran against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Tested {
    /// The address dialled, `host:port`.
    pub addr: String,
    /// The server name its certificate was checked for.
    pub server_name: String,
    /// The SPIFFE ID the checks connected as.
    pub spiffe_id: String,
    /// The route the `register` check claimed.
    pub route: String,
}

/// Every check's outcome, in the order they ran: JSON in [`FORMAT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Report {
    /// [`FORMAT`].
    pub format: &'static str,
    /// The version of the checks, [`SPEC`].
    pub spec: &'static str,
    /// The kit's crate version, which ran them.
    pub kit: &'static str,
    /// The protocol checked, `tw/1`.
    pub protocol: &'static str,
    /// When the run started, in milliseconds since 1970.
    pub started_ms: u64,
    /// What it ran against.
    pub target: Tested,
    /// Whether every check passed.
    pub passed: bool,
    /// The outcomes.
    pub outcomes: Vec<Outcome>,
}

impl Report {
    /// Whether every check passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.passed
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in &self.outcomes {
            let mark = if o.passed { "pass" } else { "FAIL" };
            writeln!(f, "{mark} {} {:<10} {}", o.id, o.check, o.detail)?;
        }
        let passed = self.outcomes.iter().filter(|o| o.passed).count();
        write!(
            f,
            "{passed} of {} checks passed (conformance {SPEC})",
            self.outcomes.len()
        )
    }
}

/// Runs every check against `target`, one after another.
pub async fn run(target: &Target) -> Report {
    let started_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let outcomes = vec![
        checks::alpn(target).await,
        checks::malformed(target).await,
        checks::oversized(target).await,
        checks::version(target).await,
        checks::identity(target).await,
        checks::register(target).await,
    ];
    Report {
        format: FORMAT,
        spec: SPEC,
        kit: env!("CARGO_PKG_VERSION"),
        protocol: std::str::from_utf8(ALPN).unwrap_or("tw/1"),
        started_ms,
        target: Tested {
            addr: target.addr.clone(),
            server_name: target.server_name.to_str().into_owned(),
            spiffe_id: target.spiffe_id.clone(),
            route: target.route.clone(),
        },
        passed: outcomes.iter().all(|o| o.passed),
        outcomes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ids are a promise: a report names them, and tools key on
    /// them. This list only grows; a changed or removed line here breaks
    /// conformance 1.0.
    #[test]
    fn check_ids_never_change() {
        let ids: Vec<(&str, &str)> = CHECKS.iter().map(|c| (c.id, c.name)).collect();
        assert_eq!(
            ids,
            [
                ("TWC-001", "alpn"),
                ("TWC-002", "malformed"),
                ("TWC-003", "oversized"),
                ("TWC-004", "version"),
                ("TWC-005", "identity"),
                ("TWC-006", "register"),
            ]
        );
        assert_eq!(check("version").id, "TWC-004");
        assert_eq!(check("nothing").id, "TWC-000");
    }
}
