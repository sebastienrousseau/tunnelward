// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn stamp(client: &str, legacy: bool) -> Stamp<'static> {
    Stamp {
        client: client.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
        proto: "https",
        host: Some("mcp.example.org"),
        via: "tunnelward",
        http_version: "2",
        legacy,
    }
}

fn get<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

#[test]
fn client_sent_forwarding_headers_are_replaced() {
    let mut h = HeaderMap::new();
    for (k, v) in [
        ("forwarded", "for=6.6.6.6"),
        ("x-forwarded-for", "6.6.6.6"),
        ("x-real-ip", "6.6.6.6"),
        ("via", "1.1 cdn"),
    ] {
        h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    rewrite(&mut h, &stamp("203.0.113.7", true));
    assert_eq!(
        get(&h, "forwarded"),
        Some("for=203.0.113.7;proto=https;host=\"mcp.example.org\"")
    );
    assert_eq!(get(&h, "x-forwarded-for"), Some("203.0.113.7"));
    assert_eq!(get(&h, "x-forwarded-host"), Some("mcp.example.org"));
    assert_eq!(get(&h, "via"), Some("1.1 cdn, 2 tunnelward"));
    assert_eq!(get(&h, "x-real-ip"), None);
}

#[test]
fn ipv6_is_quoted_and_legacy_headers_can_be_off() {
    let mut h = HeaderMap::new();
    h.insert(
        HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_static("6.6.6.6"),
    );
    rewrite(&mut h, &stamp("2001:db8::7", false));
    assert_eq!(
        get(&h, "forwarded"),
        Some("for=\"[2001:db8::7]\";proto=https;host=\"mcp.example.org\"")
    );
    assert_eq!(
        get(&h, "x-forwarded-for"),
        None,
        "the spoofed one is gone and none is added"
    );
}
