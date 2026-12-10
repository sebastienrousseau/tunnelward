// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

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
fn protocol_limits_that_break_the_protocol_are_problems() -> Result<(), Box<dyn std::error::Error>>
{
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
