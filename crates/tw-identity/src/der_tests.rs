// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn lengths_short_long_and_refused() {
    assert_eq!(
        next(&[0x04, 0x01, 0xaa]),
        Some((0x04, &[0xaa][..], &[][..]))
    );
    let long = [&[0x04, 0x81, 0x80][..], &[0; 0x80]].concat();
    assert_eq!(next(&long).map(|(_, c, _)| c.len()), Some(0x80));
    assert_eq!(next(&[0x30, 0x80, 0x00, 0x00]), None, "indefinite");
    assert_eq!(
        next(&[0x04, 0x85, 1, 0, 0, 0, 0]),
        None,
        "five length bytes"
    );
    assert_eq!(next(&[0x1f, 0x01, 0x00]), None, "high tag number");
    assert_eq!(next(&[0x04, 0x02, 0xaa]), None, "short content");
}

#[test]
fn whole_wants_one_tlv_of_the_tag() {
    assert_eq!(whole(&[0x30, 0x00], 0x30), Some(&[][..]));
    assert_eq!(whole(&[0x30, 0x00], 0x31), None);
    assert_eq!(whole(&[0x30, 0x00, 0x00], 0x30), None);
}
