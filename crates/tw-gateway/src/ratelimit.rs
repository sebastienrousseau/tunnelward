// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Token buckets for the ingress (G13): one per client address, and,
//! when set, one per OAuth client.
//!
//! Each key (an address, a client) gets `burst` tokens, refilled at
//! `per_second`; a request takes one, and with none left gets 429 and
//! how long to wait. At most `max_clients` keys are tracked. When the
//! table is full, buckets that have refilled completely are dropped
//! first; if it is still full, an unknown key is let through untracked.
//! Rate limiting cannot stop a distributed flood, so it must not become
//! the way to exhaust the gateway's memory either.
//!
//! With a store shared by several gateways (ADR 0004) the limit is
//! counted there instead, in fixed windows of `burst / per_second`
//! seconds, so a client cannot multiply its rate by spreading requests.
//! If the store fails, each gateway falls back to a local bucket of the
//! limit divided by `gateways` (fail open, approximately).

use std::collections::HashMap;
use std::fmt::Display;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use crate::SharedState;

/// Rate-limit settings. `per_second` of zero turns limiting off.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RateLimit {
    /// Tokens added per second.
    pub per_second: f64,
    /// Bucket size: the burst a client may send at once.
    pub burst: u32,
    /// Most keys (client addresses, or OAuth clients) tracked at once.
    pub max_clients: usize,
    /// How many gateways share the limit through a shared store; each
    /// falls back to its share when the store fails.
    pub gateways: u32,
}

impl Default for RateLimit {
    /// 50 requests a second per address, bursts of 100, 100,000
    /// addresses, one gateway.
    fn default() -> Self {
        Self {
            per_second: 50.0,
            burst: 100,
            max_clients: 100_000,
            gateways: 1,
        }
    }
}

/// An ingress limit on keys of type `K`: shared when the store is, local
/// otherwise.
#[derive(Debug)]
pub(crate) struct IngressLimit<K = IpAddr> {
    config: RateLimit,
    /// Put before each key in the shared store, so two limits never count
    /// in one window: empty for addresses, as before 0.0.35.
    prefix: &'static str,
    local: Limiter<K>,
    /// This gateway's share, for when the shared store fails.
    fallback: Limiter<K>,
}

impl IngressLimit {
    /// The limit per client address.
    pub(crate) fn new(config: RateLimit) -> Self {
        Self::keyed(config, "")
    }
}

impl<K: Hash + Eq + Display> IngressLimit<K> {
    /// A limit whose keys are stored under `prefix` in a shared store.
    pub(crate) fn keyed(config: RateLimit, prefix: &'static str) -> Self {
        let gateways = config.gateways.max(1);
        let fallback = RateLimit {
            per_second: config.per_second / f64::from(gateways),
            burst: config.burst.div_ceil(gateways),
            ..config
        };
        Self {
            config,
            prefix,
            local: Limiter::new(config),
            fallback: Limiter::new(fallback),
        }
    }

    /// Counts a request from `key`, or says how long until one is allowed.
    pub(crate) async fn check(
        &self,
        state: &dyn SharedState,
        key: K,
        now: Instant,
    ) -> Result<(), Duration> {
        if !state.is_shared() || self.config.per_second <= 0.0 {
            return self.local.check(key, now);
        }
        let window = window_ms(&self.config);
        let at = crate::state::millis(SystemTime::now());
        let stored = format!("rate:{}{key}:{}", self.prefix, at / window);
        let left = Duration::from_millis(window - at % window);
        match state.count(&stored, left).await {
            Ok(n) if n <= u64::from(self.config.burst) => Ok(()),
            Ok(_) => Err(left),
            Err(_) => self.fallback.check(key, now),
        }
    }
}

/// The shared window, `burst / per_second`, at least one second.
fn window_ms(config: &RateLimit) -> u64 {
    let window = Duration::try_from_secs_f64(f64::from(config.burst) / config.per_second)
        .unwrap_or(Duration::MAX);
    u64::try_from(window.as_millis())
        .unwrap_or(u64::MAX)
        .max(1000)
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

/// The buckets, one per key.
#[derive(Debug)]
pub(crate) struct Limiter<K = IpAddr> {
    config: RateLimit,
    buckets: Mutex<HashMap<K, Bucket>>,
}

impl Limiter {
    /// `count` attempts per address per minute, all usable at once, for
    /// the default number of addresses; zero turns limiting off.
    pub(crate) fn per_minute(count: u32) -> Self {
        Self::new(RateLimit {
            per_second: f64::from(count) / 60.0,
            burst: count,
            ..RateLimit::default()
        })
    }
}

impl<K: Hash + Eq> Limiter<K> {
    pub(crate) fn new(config: RateLimit) -> Self {
        Self {
            config,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes a token for `key` at `now`, or says how long until one is
    /// free.
    pub(crate) fn check(&self, key: K, now: Instant) -> Result<(), Duration> {
        if self.config.per_second <= 0.0 {
            return Ok(());
        }
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.has_room_for(&mut buckets, &key, now) {
            return Ok(());
        }
        let burst = f64::from(self.config.burst);
        let bucket = buckets.entry(key).or_insert(Bucket {
            tokens: burst,
            at: now,
        });
        self.take(bucket, now)
    }

    /// Whether `key` has or can get a bucket; when the table is full,
    /// refilled buckets are pruned first.
    fn has_room_for(&self, buckets: &mut HashMap<K, Bucket>, key: &K, now: Instant) -> bool {
        if buckets.contains_key(key) || buckets.len() < self.config.max_clients {
            return true;
        }
        self.prune(buckets, now);
        buckets.len() < self.config.max_clients
    }

    fn take(&self, bucket: &mut Bucket, now: Instant) -> Result<(), Duration> {
        bucket.tokens = self.refill(*bucket, now);
        bucket.at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return Ok(());
        }
        Err(Duration::from_secs_f64(
            (1.0 - bucket.tokens) / self.config.per_second,
        ))
    }

    fn refill(&self, bucket: Bucket, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(bucket.at).as_secs_f64();
        (bucket.tokens + elapsed * self.config.per_second).min(f64::from(self.config.burst))
    }

    fn prune(&self, buckets: &mut HashMap<K, Bucket>, now: Instant) {
        let burst = f64::from(self.config.burst);
        buckets.retain(|_, b| self.refill(*b, now) < burst);
    }
}

#[cfg(test)]
#[path = "ratelimit_tests.rs"]
mod tests;
