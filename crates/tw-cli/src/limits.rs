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
//!
//! [limits.protocol]             # the tunnel's own limits (tunnelward-proto)
//! max_frame_len = 65536         # a connector's frame before it is admitted
//! max_routes_per_identity = 64  # routes one connector identity may claim
//! max_domains_per_identity = 16 # domains one connector identity may claim
//! max_domains = 1024            # domains this gateway serves
//! max_waiting_per_route = 1024  # requests waiting for a free connector
//! max_policy_body = 1048576     # bytes of a body read for a policy decision
//! max_concurrent_streams = 256  # granted to each connector connection,
//! max_header_list_size = 65536  # which follows them (they are in the
//! initial_stream_window = 262144        # Accept frame)
//! initial_connection_window = 4194304   # windows: at most 2^31 - 1
//! ```
//!
//! A frame limit below a connector's register frame (its routes and any
//! attestation) refuses that connector; a header list below the
//! connector's result findings (ADR 0020, at most 16 short values)
//! fails those answers.

use std::time::Duration;

use serde::Deserialize;
use tunnelward_gateway::{Config, RateLimit};
use tunnelward_proto::{Limits, MAX_WINDOW};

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
    protocol: Option<Protocol>,
}

/// The `[limits.protocol]` table: [`Limits`] and the stream limits it
/// grants, each kept at its default when absent.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Protocol {
    max_frame_len: Option<u32>,
    max_routes_per_identity: Option<u16>,
    max_domains_per_identity: Option<u16>,
    max_domains: Option<u32>,
    max_waiting_per_route: Option<u32>,
    max_policy_body: Option<u32>,
    max_concurrent_streams: Option<u32>,
    max_header_list_size: Option<u32>,
    initial_stream_window: Option<u32>,
    initial_connection_window: Option<u32>,
}

impl Protocol {
    /// Each limit by name, as set.
    fn named(&self) -> [(&'static str, Option<u32>); 10] {
        [
            ("max_frame_len", self.max_frame_len),
            (
                "max_routes_per_identity",
                self.max_routes_per_identity.map(u32::from),
            ),
            (
                "max_domains_per_identity",
                self.max_domains_per_identity.map(u32::from),
            ),
            ("max_domains", self.max_domains),
            ("max_waiting_per_route", self.max_waiting_per_route),
            ("max_policy_body", self.max_policy_body),
            ("max_concurrent_streams", self.max_concurrent_streams),
            ("max_header_list_size", self.max_header_list_size),
            ("initial_stream_window", self.initial_stream_window),
            ("initial_connection_window", self.initial_connection_window),
        ]
    }

    /// Checks every limit: at least 1, and a window at most
    /// [`MAX_WINDOW`], which HTTP/2 cannot exceed.
    fn check(&self, problems: &mut Problems) {
        for (name, value) in self.named() {
            if value == Some(0) {
                problems.push(format!("[limits.protocol] {name}: at least 1"));
            }
            let window = name.starts_with("initial_");
            if window && value.is_some_and(|v| v > MAX_WINDOW) {
                problems.push(format!("[limits.protocol] {name}: at most {MAX_WINDOW}"));
            }
        }
    }

    /// `limits` with the ones set here.
    fn apply(&self, limits: &mut Limits) {
        limits.max_frame_len = self.max_frame_len.unwrap_or(limits.max_frame_len);
        let routes = self.max_routes_per_identity;
        limits.max_routes_per_identity = routes.unwrap_or(limits.max_routes_per_identity);
        let domains = self.max_domains_per_identity;
        limits.max_domains_per_identity = domains.unwrap_or(limits.max_domains_per_identity);
        limits.max_domains = self.max_domains.unwrap_or(limits.max_domains);
        let waiting = self.max_waiting_per_route;
        limits.max_waiting_per_route = waiting.unwrap_or(limits.max_waiting_per_route);
        limits.max_policy_body = self.max_policy_body.unwrap_or(limits.max_policy_body);
        let s = &mut limits.stream;
        s.max_concurrent_streams = self
            .max_concurrent_streams
            .unwrap_or(s.max_concurrent_streams);
        s.max_header_list_size = self.max_header_list_size.unwrap_or(s.max_header_list_size);
        s.initial_stream_window = self
            .initial_stream_window
            .unwrap_or(s.initial_stream_window);
        let connection = self.initial_connection_window;
        s.initial_connection_window = connection.unwrap_or(s.initial_connection_window);
    }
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
    if let Some(p) = &section.protocol {
        p.check(problems);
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
    if let Some(p) = &section.protocol {
        p.apply(&mut gateway.limits);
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
    fn every_protocol_limit_is_set_from_the_file() -> Result<(), Box<dyn std::error::Error>> {
        let (gateway, problems) = applied(
            "[protocol]\nmax_frame_len = 32768\nmax_routes_per_identity = 8\n\
             max_domains_per_identity = 2\nmax_domains = 100\nmax_waiting_per_route = 50\n\
             max_policy_body = 4096\nmax_concurrent_streams = 32\n\
             max_header_list_size = 16384\ninitial_stream_window = 65535\n\
             initial_connection_window = 2147483647\n",
        )?;
        assert_eq!(problems, Problems::new());
        let l = gateway.limits;
        assert_eq!(
            (
                l.max_frame_len,
                l.max_routes_per_identity,
                l.max_domains_per_identity
            ),
            (32_768, 8, 2)
        );
        assert_eq!(
            (l.max_domains, l.max_waiting_per_route, l.max_policy_body),
            (100, 50, 4096)
        );
        let s = l.stream;
        assert_eq!(
            (s.max_concurrent_streams, s.max_header_list_size),
            (32, 16_384)
        );
        assert_eq!(
            (s.initial_stream_window, s.initial_connection_window),
            (65_535, tunnelward_proto::MAX_WINDOW)
        );
        assert_eq!(
            applied("[protocol]\n")?.0.limits,
            config()?.limits,
            "absent: the defaults"
        );
        Ok(())
    }

    #[test]
    fn protocol_limits_that_break_the_protocol_are_problems()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_, problems) = applied(
            "[protocol]\nmax_frame_len = 0\nmax_routes_per_identity = 0\n\
             max_concurrent_streams = 0\ninitial_connection_window = 2147483648\n",
        )?;
        for expected in [
            "[limits.protocol] max_frame_len: at least 1",
            "[limits.protocol] max_routes_per_identity: at least 1",
            "[limits.protocol] max_concurrent_streams: at least 1",
            "[limits.protocol] initial_connection_window: at most 2147483647",
        ] {
            assert!(
                problems.iter().any(|p| p.starts_with(expected)),
                "{expected} missing from {problems:?}"
            );
        }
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
