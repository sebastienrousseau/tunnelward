// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn connector_ids_parse_from_32_hex_digits() {
    let id = connector_id("000102030405060708090a0b0c0d0e0f");
    assert_eq!(
        id,
        Some(ConnectorId([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        ]))
    );
    assert_eq!(connector_id("00"), None);
    assert_eq!(connector_id("zz0102030405060708090a0b0c0d0e0f"), None);
    assert_eq!(connector_id("é0102030405060708090a0b0c0d0e0"), None);
}

#[test]
fn drain_deadlines_default_and_are_capped() {
    assert_eq!(drain_deadline("route=mcp"), Some(DEFAULT_DRAIN));
    assert_eq!(
        drain_deadline("deadline_ms=250"),
        Some(Duration::from_millis(250))
    );
    assert_eq!(drain_deadline("deadline_ms=600001"), None);
    assert_eq!(drain_deadline("deadline_ms=soon"), None);
}

#[test]
fn without_a_token_only_loopback_is_served() {
    let request = Request::new(());
    let open = AdminConfig::default();
    assert!(authorized(
        &open,
        "127.0.0.1".parse().unwrap_or(IpAddr::from([0; 4])),
        &request
    ));
    assert!(authorized(
        &open,
        "::1".parse().unwrap_or(IpAddr::from([0; 4])),
        &request
    ));
    assert!(!authorized(&open, IpAddr::from([192, 0, 2, 1]), &request));
}

#[test]
fn tokens_compare_whole() {
    assert!(same(b"secret", b"secret"));
    assert!(!same(b"secret", b"secreT"));
    assert!(!same(b"secret", b"secret2"));
}
