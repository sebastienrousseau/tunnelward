// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why a connector session failed.

use core::fmt;
use std::io;

use tunnelward_proto::Reject;
use tunnelward_proto::io::{ReadError, WriteError};

/// A connector session failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The TCP connection or TLS handshake failed.
    Connect(io::Error),
    /// The gateway agreed to neither ALPN `tw/2` nor `tw/1`.
    Alpn,
    /// Registration took longer than the configured timeout.
    Timeout,
    /// The register frame could not be sent.
    Write(WriteError),
    /// The gateway's answer could not be read.
    Read(ReadError),
    /// The gateway refused the registration.
    Rejected(Reject),
    /// The gateway answered with something other than Accept or Reject.
    UnexpectedFrame,
    /// The HTTP/2 connection failed after registration.
    Http(hyper::Error),
    /// The attestation file could not be read.
    Attestation(io::Error),
}

impl Error {
    /// The error's stable id, explained at [`Error::docs_url`]. A
    /// rejection carries its [`RejectCode`](tunnelward_proto::RejectCode)'s id.
    #[must_use]
    pub fn id(&self) -> &'static str {
        match self {
            Self::Connect(_) => "TW-C001",
            Self::Alpn => "TW-C002",
            Self::Timeout => "TW-C003",
            Self::Write(_) => "TW-C004",
            Self::Read(_) => "TW-C005",
            Self::Rejected(reject) => reject.code.id(),
            Self::UnexpectedFrame => "TW-C006",
            Self::Http(_) => "TW-C007",
            Self::Attestation(_) => "TW-C008",
        }
    }

    /// Where this error is explained.
    #[must_use]
    pub fn docs_url(&self) -> String {
        tunnelward_proto::error_url(self.id())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "cannot reach the gateway: {e}"),
            Self::Alpn => f.write_str("the gateway agreed to neither protocol tw/2 nor tw/1"),
            Self::Timeout => f.write_str("registration timed out"),
            Self::Write(e) => e.fmt(f),
            Self::Read(e) => e.fmt(f),
            Self::Rejected(r) => write!(f, "registration rejected ({:?}): {}", r.code, r.reason),
            Self::UnexpectedFrame => f.write_str("the gateway sent an unexpected frame"),
            Self::Http(e) => write!(f, "HTTP/2 connection failed: {e}"),
            Self::Attestation(e) => write!(f, "cannot read the attestation file: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) | Self::Attestation(e) => Some(e),
            Self::Write(e) => Some(e),
            Self::Read(e) => Some(e),
            Self::Http(e) => Some(e),
            _ => None,
        }
    }
}
