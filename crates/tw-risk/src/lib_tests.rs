// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn prefixes_and_keys() {
    assert_eq!(prefix("192.0.2.77".parse().unwrap()), "192.0.2.0/24");
    assert_eq!(
        prefix("2001:db8:1:2::9".parse().unwrap()),
        "2001:db8:1::/48"
    );
    assert_eq!(prefix("::ffff:192.0.2.1".parse().unwrap()), "192.0.2.0/24");
    let k = key("prefix", "192.0.2.0/24");
    assert!(k.starts_with("tw:risk:prefix:") && !k.contains("192.0.2"));
    assert_ne!(key("subject", "a"), key("tool", "a"));
}

#[test]
fn contains_finds_and_misses() {
    assert!(contains(b"{\"q\":\"CANARY-77\"}", b"CANARY-77"));
    assert!(!contains(b"CANARY-7", b"CANARY-77"));
    assert!(!contains(b"anything", b""));
}
