// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use serde_json::json;

#[test]
fn each_connection_is_a_line_and_hybrids_are_counted() {
    let inventory = json!({"connections": 2, "detail": [
        {"connector": "ab", "peer": "10.0.0.4", "tls": {
            "version": "TLSv1_3", "key_exchange": "X25519MLKEM768",
            "cipher_suite": "TLS13_AES_256_GCM_SHA384", "peer_key": "ECDSA P-256"}},
        {"connector": "cd", "tls": {"version": "TLSv1_3", "key_exchange": "X25519"}},
    ]});
    let text = report(&inventory).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[1].contains("X25519MLKEM768") && lines[1].ends_with("ECDSA P-256"));
    assert!(
        lines[2].starts_with("cd ") && lines[2].contains(" - "),
        "{text}"
    );
    assert_eq!(
        lines[3],
        "connections 2, hybrid post-quantum 1, classical 1"
    );
    assert!(report(&json!({"connections": 0})).is_err());
}
