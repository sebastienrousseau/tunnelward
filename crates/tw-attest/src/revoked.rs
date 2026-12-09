// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Revoked statements.

use std::collections::HashSet;

/// Statements a gateway no longer accepts, by the SHA-256 of their signed
/// payload ([`crate::Attested::digest`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revoked(HashSet<[u8; 32]>);

impl Revoked {
    /// A list from text: one hex SHA-256 per line; blank lines and text
    /// after `#` are ignored.
    ///
    /// # Errors
    ///
    /// The first line that is not a digest, by number, or more than
    /// `max` digests ([`crate::Limits::max_revoked`]).
    pub fn parse(text: &str, max: usize) -> Result<Self, String> {
        let mut set = HashSet::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let digest = tunnelward_audit::unhex(line)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| format!("line {}: not a hex SHA-256", n + 1))?;
            if set.insert(digest) && set.len() > max {
                return Err(format!("more than {max} digests"));
            }
        }
        Ok(Self(set))
    }

    /// Whether `digest` is revoked.
    #[must_use]
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.0.contains(digest)
    }

    /// How many statements are revoked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
#[path = "revoked_tests.rs"]
mod tests;
