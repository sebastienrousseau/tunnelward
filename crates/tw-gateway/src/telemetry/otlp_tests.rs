// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn spans_go_over_tls_or_stay_on_the_machine() {
    let ok = [
        "https://otel.example.org:4318",
        "http://127.0.0.1:4318/",
        "http://[::1]:4318",
        "http://localhost:4318",
    ];
    for endpoint in ok {
        assert!(signal_url(endpoint, "traces").is_ok(), "{endpoint}");
    }
    assert_eq!(
        signal_url("https://otel.example.org:4318/", "traces").map(|u| u.to_string()),
        Ok("https://otel.example.org:4318/v1/traces".into())
    );
    for endpoint in [
        "http://otel.example.org:4318",
        "http://10.0.0.5:4318",
        "ftp://x",
        "otel:4318",
    ] {
        assert!(signal_url(endpoint, "traces").is_err(), "{endpoint}");
    }
}
