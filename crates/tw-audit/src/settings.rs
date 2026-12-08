// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! How a [`Sink`](crate::Sink) writes, and where its lines go after.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tunnelward_crypto::composite::SigningKey;

/// How a [`Sink`](crate::Sink) writes.
#[derive(Debug)]
#[non_exhaustive]
pub struct Settings {
    /// The log file, created if absent, continued if not.
    pub path: PathBuf,
    /// Signs checkpoints, and receipts when they are on.
    pub key: SigningKey,
    /// The key for pseudonyms.
    pub pseudonym_key: [u8; crate::PSEUDONYM_KEY_LEN],
    /// A checkpoint after this many lines (1,000 by default).
    pub checkpoint_every: u64,
    /// A checkpoint after this long with unsigned lines (60 s).
    pub checkpoint_interval: Duration,
    /// Days to keep raw addresses beside the log; 0 (the default) keeps
    /// none. At most [`MAX_RAW_DAYS`](crate::MAX_RAW_DAYS).
    pub raw_days: u32,
    /// Whether answers carry a signed receipt.
    pub receipts: bool,
    /// Entries waiting to be written before more are dropped (16,384).
    pub queue: usize,
    /// Where each line goes once written, such as a SIEM forwarder.
    pub forward: Option<Arc<dyn Forward>>,
    /// The public keys that signed the log's earlier checkpoints, before
    /// `key`: what reading the whole log back needs after a rotation and
    /// a restart. None by default.
    pub previous_keys: Vec<Vec<u8>>,
}

/// Takes each line after the log has written it: the file stays the
/// record, and what is forwarded is a copy (a SIEM export, ADR 0013).
pub trait Forward: Send + Sync + core::fmt::Debug {
    /// `line`, without its newline, was written. Called on the writer's
    /// thread, so it must not block.
    fn line(&self, line: &[u8]);
}

impl Settings {
    /// Defaults for the log at `path`.
    #[must_use]
    pub fn new(path: PathBuf, key: SigningKey, pseudonym_key: [u8; 32]) -> Self {
        Self {
            path,
            key,
            pseudonym_key,
            checkpoint_every: 1000,
            checkpoint_interval: Duration::from_secs(60),
            raw_days: 0,
            receipts: false,
            queue: 16_384,
            forward: None,
            previous_keys: Vec::new(),
        }
    }
}
