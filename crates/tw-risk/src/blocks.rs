// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Subjects and sessions a canary ended, until their block runs out.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// Blocked keys and when each block ends, at most `max` of them; at
/// capacity, the block ending soonest gives way.
#[derive(Debug, Default)]
pub(crate) struct Blocks {
    until: Mutex<HashMap<String, Instant>>,
}

impl Blocks {
    /// Blocks `key` until `until`.
    pub(crate) fn block(&self, key: String, until: Instant, max: usize) {
        let mut map = self.until.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        map.retain(|_, end| *end > now);
        let full = !map.contains_key(&key) && map.len() >= max.max(1);
        let soonest = full.then(|| {
            let soonest = map.iter().min_by_key(|(_, end)| **end);
            soonest.map(|(k, _)| k.clone())
        });
        if let Some(k) = soonest.flatten() {
            map.remove(&k);
        }
        map.insert(key, until);
    }

    /// Whether `key` is blocked at `now`.
    pub(crate) fn is_blocked(&self, key: &str, now: Instant) -> bool {
        let map = self.until.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(key).is_some_and(|end| *end > now)
    }
}

#[cfg(test)]
#[path = "blocks_tests.rs"]
mod tests;
