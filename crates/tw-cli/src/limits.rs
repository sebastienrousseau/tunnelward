// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The gateway file's `[limits]` section: the ingress limits, each with
//! its default (AGENTS.md rule 2).
//!
//! ```toml
//! [limits]                      # optional; the defaults are shown
//! max_url_bytes = 8192          # 414 above (TW-I001)
//! max_body_bytes = 16777216     # 413 above (TW-I002, TW-I003)
//! request_secs = 60             # 504 when no answer starts in time
//! idle_secs = 60                # an idle agent connection is closed
//! registrations_per_minute = 60 # per connector address; 0 turns it off
//!
//! [limits.per_address]          # a token bucket per client address (G13)
//! rate = 50.0                   # requests a second; 0 turns it off
//! burst = 100                   # requests at once
//! max_tracked = 100000          # addresses tracked; others pass untracked
//!
//! [limits.per_client]           # optional: a bucket per OAuth client
//! rate = 5.0                    # (client_id, else sub) of a valid token;
//! burst = 20                    # 429 TW-I014 over it. Off when absent
//! max_tracked = 100000
//! ```

use std::time::Duration;

use serde::Deserialize;
use tunnelward_gateway::{Config, RateLimit};

use crate::config::Problems;

/// The `[limits]` section.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Section {
    max_url_bytes: Option<usize>,
    max_body_bytes: Option<usize>,
    request_secs: Option<u64>,
    idle_secs: Option<u64>,
    registrations_per_minute: Option<u32>,
    per_address: Option<Bucket>,
    per_client: Option<Bucket>,
}

/// One token bucket's settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bucket {
    rate: f64,
    burst: Option<u32>,
    max_tracked: Option<usize>,
}

/// Checks `bucket`, named `at`, adding to `problems`.
fn check_bucket(bucket: &Bucket, at: &str, problems: &mut Problems) {
    if !bucket.rate.is_finite() || bucket.rate < 0.0 {
        problems.push(format!("{at} rate: give 0 or more requests a second"));
    }
    if bucket.rate > 0.0 && bucket.burst == Some(0) {
        problems.push(format!("{at} burst: at least 1, or set rate = 0"));
    }
    if bucket.max_tracked == Some(0) {
        problems.push(format!("{at} max_tracked: at least 1"));
    }
}

/// `bucket` over `base`.
fn bucket(bucket: &Bucket, base: RateLimit) -> RateLimit {
    RateLimit {
        per_second: bucket.rate,
        burst: bucket.burst.unwrap_or(base.burst),
        max_clients: bucket.max_tracked.unwrap_or(base.max_clients),
        ..base
    }
}

/// At least one, or a problem named `at`.
fn positive<T: Copy + Default + PartialEq>(value: Option<T>, at: &str, problems: &mut Problems) {
    if value == Some(T::default()) {
        problems.push(format!("[limits] {at}: at least 1"));
    }
}

/// Checks `section`, adding to `problems`.
pub(crate) fn check(section: &Section, problems: &mut Problems) {
    positive(section.max_url_bytes, "max_url_bytes", problems);
    positive(section.max_body_bytes, "max_body_bytes", problems);
    positive(section.request_secs, "request_secs", problems);
    positive(section.idle_secs, "idle_secs", problems);
    if let Some(b) = &section.per_address {
        check_bucket(b, "[limits.per_address]", problems);
    }
    if let Some(b) = &section.per_client {
        check_bucket(b, "[limits.per_client]", problems);
    }
}

/// Sets `section`'s limits, already checked, on `gateway`. The shared
/// store's gateway count is kept.
pub(crate) fn apply(section: &Section, gateway: &mut Config) {
    let ingress = &mut gateway.ingress;
    ingress.max_url_len = section.max_url_bytes.unwrap_or(ingress.max_url_len);
    ingress.max_body = section.max_body_bytes.unwrap_or(ingress.max_body);
    if let Some(secs) = section.request_secs {
        ingress.request_timeout = Duration::from_secs(secs);
    }
    if let Some(secs) = section.idle_secs {
        ingress.idle_timeout = Duration::from_secs(secs);
    }
    if let Some(n) = section.registrations_per_minute {
        gateway.limits.registrations_per_minute = n;
    }
    if let Some(b) = &section.per_address {
        ingress.rate_limit = bucket(b, ingress.rate_limit);
    }
    if let Some(b) = &section.per_client {
        let base = RateLimit {
            gateways: ingress.rate_limit.gateways,
            ..RateLimit::default()
        };
        ingress.client_rate_limit = Some(bucket(b, base));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Result<Config, Box<dyn std::error::Error>> {
        let (identity, _) = crate::devcert::self_signed("gateway.test", None)?;
        let tls = tunnelward_crypto::server_config(
            identity,
            tunnelward_crypto::ClientAuth::None,
            tunnelward_crypto::KeyExchange::default(),
            &tunnelward_proto::ALPNS,
        )?;
        Ok(Config::new(std::sync::Arc::new(tls)))
    }

    fn applied(text: &str) -> Result<(Config, Problems), Box<dyn std::error::Error>> {
        let section: Section = toml::from_str(text)?;
        let mut gateway = config()?;
        let mut problems = Problems::new();
        check(&section, &mut problems);
        apply(&section, &mut gateway);
        Ok((gateway, problems))
    }

    #[test]
    fn every_ingress_limit_is_set_from_the_file() -> Result<(), Box<dyn std::error::Error>> {
        let (gateway, problems) = applied(
            "max_url_bytes = 100\nmax_body_bytes = 200\nrequest_secs = 3\nidle_secs = 4\n\
             registrations_per_minute = 5\n\
             [per_address]\nrate = 2.5\nburst = 6\nmax_tracked = 7\n\
             [per_client]\nrate = 1.0\nburst = 8\n",
        )?;
        assert!(problems.is_empty(), "{problems:?}");
        let ingress = &gateway.ingress;
        assert_eq!((ingress.max_url_len, ingress.max_body), (100, 200));
        assert_eq!(ingress.request_timeout, Duration::from_secs(3));
        assert_eq!(ingress.idle_timeout, Duration::from_secs(4));
        assert_eq!(gateway.limits.registrations_per_minute, 5);
        let address = ingress.rate_limit;
        assert_eq!(
            (address.per_second, address.burst, address.max_clients),
            (2.5, 6, 7)
        );
        let client = ingress.client_rate_limit.ok_or("no per-client limit")?;
        assert_eq!((client.per_second, client.burst), (1.0, 8));
        assert_eq!(client.max_clients, RateLimit::default().max_clients);
        Ok(())
    }

    #[test]
    fn absent_limits_keep_their_defaults() -> Result<(), Box<dyn std::error::Error>> {
        let (gateway, problems) = applied("")?;
        assert_eq!(problems, Problems::new());
        let defaults = config()?;
        assert_eq!(gateway.ingress.rate_limit, defaults.ingress.rate_limit);
        assert_eq!(gateway.ingress.max_body, defaults.ingress.max_body);
        assert_eq!(gateway.ingress.client_rate_limit, None, "per client: off");
        Ok(())
    }

    #[test]
    fn nonsense_limits_are_problems() -> Result<(), Box<dyn std::error::Error>> {
        let (_, problems) = applied(
            "max_body_bytes = 0\nrequest_secs = 0\n\
             [per_address]\nrate = -1.0\n[per_client]\nrate = 1.0\nburst = 0\nmax_tracked = 0\n",
        )?;
        for expected in [
            "[limits] max_body_bytes: at least 1",
            "[limits] request_secs: at least 1",
            "[limits.per_address] rate: give 0 or more",
            "[limits.per_client] burst: at least 1",
            "[limits.per_client] max_tracked: at least 1",
        ] {
            assert!(
                problems.iter().any(|p| p.starts_with(expected)),
                "{expected} missing from {problems:?}"
            );
        }
        Ok(())
    }
}
