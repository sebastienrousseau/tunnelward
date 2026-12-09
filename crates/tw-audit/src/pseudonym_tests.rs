// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn pseudonyms_are_stable_per_key_and_field() {
    let a = Pseudonyms::new(&[1; KEY_LEN]);
    let b = Pseudonyms::new(&[2; KEY_LEN]);
    let ip = a.of("ip", b"192.0.2.1");
    assert_eq!(ip.len(), 32);
    assert_eq!(ip, a.of("ip", b"192.0.2.1"));
    assert_ne!(ip, a.of("ip", b"192.0.2.2"));
    assert_ne!(ip, a.of("cert", b"192.0.2.1"));
    assert_ne!(ip, b.of("ip", b"192.0.2.1"));
    assert!(!ip.contains("192"));
}

#[test]
fn the_key_does_not_print() {
    let shown = format!("{:?}", Pseudonyms::new(&[9; KEY_LEN]));
    assert_eq!(shown, "Pseudonyms { .. }");
}
