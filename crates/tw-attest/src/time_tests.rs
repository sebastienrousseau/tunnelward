// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn reads_what_go_writes() {
    assert_eq!(parse("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse("2000-02-29T12:34:56Z"), Some(951_827_696));
    assert_eq!(parse("2026-11-06T10:00:00.123456789Z"), Some(1_793_959_200));
    assert_eq!(parse("2026-11-06T11:00:00+01:00"), Some(1_793_959_200));
    assert_eq!(parse("2026-11-06T09:30:00.5-00:30"), Some(1_793_959_200));
}

#[test]
fn refuses_a_zone_past_23_59() {
    assert_eq!(parse("2026-11-06T10:00:00+24:00"), None);
    assert_eq!(parse("2026-11-06T10:00:00-01:60"), None);
}

#[test]
fn refuses_what_is_not_rfc_3339() {
    let bad = [
        "",
        "2026-11-06",
        "2026-11-06 10:00:00Z",
        "2026-13-06T10:00:00Z",
        "2026-02-29T10:00:00Z",
        "2026-11-06T24:00:00Z",
        "2026-11-06T10:00:00",
        "2026-11-06T10:00:00.Z",
        "2026-11-06T10:00:00+0100",
        "1969-12-31T23:59:59Z",
        "2026-11-06T10:00:00Zjunk",
        "1970-01-01T00:00:00+01:00",
    ];
    for text in bad {
        assert_eq!(parse(text), None, "{text}");
    }
}
