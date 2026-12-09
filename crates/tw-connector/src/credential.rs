// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The credential the connector holds for its target (ADR 0022): a
//! header [`Forward`](crate::Forward) sets on every request it sends to
//! the target, its own `initialize` and `tools/list` included, replacing
//! any copy the request carried. Its value is read from a
//! [`watch`] channel, so whoever holds the sender (a file read again, a
//! Vault secret renewed) rotates it without a restart. It is never
//! printed, sent to the gateway or put in an answer.

use http::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::watch;

/// A header and its current value, set on every request to the target.
#[derive(Clone)]
pub struct Credential {
    header: HeaderName,
    value: watch::Receiver<HeaderValue>,
}

impl Credential {
    /// The `header` holding whatever `value` last received.
    #[must_use]
    pub fn new(header: HeaderName, value: watch::Receiver<HeaderValue>) -> Self {
        Self { header, value }
    }

    /// Sets the header in `headers`, replacing every copy there.
    pub(crate) fn set(&self, headers: &mut HeaderMap) {
        let mut value = self.value.borrow().clone();
        value.set_sensitive(true);
        headers.insert(self.header.clone(), value);
    }
}

impl core::fmt::Debug for Credential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Credential")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}
