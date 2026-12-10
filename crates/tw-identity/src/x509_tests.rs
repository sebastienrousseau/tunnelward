// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn lengths_use_the_short_and_long_forms() {
    assert_eq!(tlv(0x04, &[1, 2]), vec![0x04, 2, 1, 2]);
    assert_eq!(&tlv(0x04, &[0; 200])[..3], &[0x04, 0x81, 200]);
    assert_eq!(&tlv(0x04, &[0; 300])[..4], &[0x04, 0x82, 0x01, 0x2c]);
}

#[test]
fn dates_match_known_days_both_ways() {
    for (day, date) in [
        (0, (1970, 1, 1)),
        (11_016, (2000, 2, 29)),
        (20_765, (2026, 11, 8)),
        (29_220, (2050, 1, 1)),
    ] {
        assert_eq!(civil(day), date);
        assert_eq!(days(date.0, date.1, date.2), Some(day));
    }
}

#[test]
fn times_switch_form_at_2050_and_read_back() {
    let at = 20_765 * 86_400 + 3_723;
    assert_eq!(time(at), tlv(UTC_TIME, b"261108010203Z"));
    let later = 29_220 * 86_400 + 59;
    assert_eq!(time(later), tlv(GENERALIZED_TIME, b"20500101000059Z"));
    for secs in [0, at, later, 29_219 * 86_400 + 86_399] {
        let encoded = time(secs);
        assert_eq!(read_time(encoded[0], &encoded[2..]), Some(secs));
    }
}

#[test]
fn times_out_of_form_are_refused() {
    assert_eq!(read_time(UTC_TIME, b"261108010203"), None, "no Z");
    assert_eq!(read_time(UTC_TIME, b"261308010203Z"), None, "month 13");
    assert_eq!(read_time(UTC_TIME, b"2611080102+3Z"), None, "not digits");
    assert_eq!(read_time(GENERALIZED_TIME, b"261108010203Z"), None);
    assert_eq!(read_time(UTC_TIME, b"691231235959Z"), None, "before 1970");
    // Found by the `certificate` fuzz target: the date arithmetic ran
    // before the range check, and 1 March minus one day, for day 00
    // of March, underflowed.
    assert_eq!(read_time(UTC_TIME, b"260300010203Z"), None, "March 00");
    assert_eq!(
        read_time(GENERALIZED_TIME, b"20260300010203Z"),
        None,
        "March 00"
    );
    assert_eq!(read_time(UTC_TIME, b"260001010203Z"), None, "month 00");
}

#[test]
fn times_with_non_ascii_text_are_refused_not_a_panic() {
    // Found by the `certificate` fuzz target: a two-byte character
    // across the byte where the year ends made slicing by bytes
    // panic. Each text has the length its form requires, in bytes.
    let utc = "2\u{2c2}110801020"; // 12 bytes: '\u{2c2}' is bytes 1..3
    assert_eq!(utc.len(), 12);
    assert_eq!(read_time(UTC_TIME, format!("{utc}Z").as_bytes()), None);
    let generalized = "202\u{2c2}110801020"; // 14 bytes: bytes 3..5
    assert_eq!(generalized.len(), 14);
    assert_eq!(
        read_time(GENERALIZED_TIME, format!("{generalized}Z").as_bytes()),
        None
    );
}

/// A certificate whose tbsCertificate is `fields`.
fn cert_of(fields: &[&[u8]]) -> Vec<u8> {
    seq(&[&seq(fields), &seq(&[]), &bits(&[])])
}

#[test]
fn a_tbs_of_the_wrong_shape_is_not_read() {
    let time = tlv(0x17, b"260101000000Z");
    let version = tlv(0xa0, &tlv(0x02, &[2]));
    let fields = |validity: &[u8]| {
        let int = tlv(0x02, &[1]);
        let empty = seq(&[]);
        cert_of(&[&version, &int, &empty, &empty, validity, &empty, &empty])
    };
    let read = tbs(&fields(&seq(&[&time, &time]))).map(|t| t.validity);
    assert_eq!(
        read,
        Some((1_767_225_600, 1_767_225_600)),
        "the shape that reads"
    );
    assert!(tbs(&fields(&seq(&[&time]))).is_none(), "one time");
    assert!(
        tbs(&fields(&tlv(0x02, &[1]))).is_none(),
        "validity not a SEQUENCE"
    );
    let whole = fields(&seq(&[&time, &time]));
    let only_tbs = der::items(der::whole(&whole, SEQUENCE).unwrap_or_default()).unwrap_or_default();
    let tbs_alone = seq(&[&tlv(SEQUENCE, only_tbs[0].1)]);
    assert!(tbs(&tbs_alone).is_none(), "no signature parts");
}

#[test]
fn only_a_p256_key_has_a_point() {
    let point = [&[4][..], &[7; 64]].concat();
    let content = |spki: Vec<u8>| {
        der::whole(&spki, SEQUENCE)
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    };
    assert!(p256_point(&content(p256_spki(&point))).is_some());
    assert_eq!(p256_point(&content(seq(&[&seq(&[])]))), None, "no key");
}
