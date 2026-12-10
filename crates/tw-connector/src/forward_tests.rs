// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn hop_by_hop_headers_and_those_connection_names_are_removed() {
    let mut h = HeaderMap::new();
    for (k, v) in [
        ("connection", "close, x-private"),
        ("keep-alive", "timeout=5"),
        ("transfer-encoding", "chunked"),
        ("x-private", "1"),
        ("x-kept", "1"),
        ("content-type", "text/plain"),
    ] {
        h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    strip_hop_by_hop(&mut h);
    let mut left: Vec<&str> = h.keys().map(HeaderName::as_str).collect();
    left.sort_unstable();
    assert_eq!(left, ["content-type", "x-kept"]);
}
