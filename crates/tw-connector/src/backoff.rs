// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reconnect delays: decorrelated jitter (FR-1).
//!
//! Each delay is random between `base` and three times the previous one,
//! capped at `cap`. Connectors that lost the same gateway at the same
//! moment spread out instead of reconnecting in lockstep.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::time::Duration;

/// Decorrelated-jitter backoff.
#[derive(Debug, Clone)]
pub struct Backoff {
    base: Duration,
    cap: Duration,
    previous: Duration,
}

impl Backoff {
    /// Delays start near `base` and never exceed `cap`.
    #[must_use]
    pub fn new(base: Duration, cap: Duration) -> Self {
        Self {
            base,
            cap: cap.max(base),
            previous: base,
        }
    }

    /// The next delay.
    pub fn next_delay(&mut self) -> Duration {
        let upper = (self.previous * 3).min(self.cap);
        let span = upper.saturating_sub(self.base);
        let delay = (self.base + span.mul_f64(unit_random())).min(self.cap);
        self.previous = delay;
        delay
    }

    /// Starts again from `base`, after a connection that worked.
    pub fn reset(&mut self) {
        self.previous = self.base;
    }
}

/// A random fraction in `[0, 1)` from the standard library's randomly
/// keyed hasher; jitter needs spread, not secrecy.
pub(crate) fn unit_random() -> f64 {
    let bits = u32::try_from(RandomState::new().hash_one(0_u8) >> 32).unwrap_or(0);
    f64::from(bits) / 4_294_967_296.0
}

#[cfg(test)]
#[path = "backoff_tests.rs"]
mod tests;
