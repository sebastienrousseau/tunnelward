// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn fields_of_each_wire_type_are_read() {
    // 1: varint 150; 2: bytes "hi"; 3: fixed64; 4: fixed32.
    let msg = [
        0x08, 0x96, 0x01, 0x12, 2, b'h', b'i', 0x19, 0, 0, 0, 0, 0, 0, 0, 0, 0x25, 0, 0, 0, 0,
    ];
    let f = fields(&msg).unwrap_or_default();
    assert_eq!(
        f,
        [
            (1, Value::Varint(150)),
            (2, Value::Bytes(b"hi")),
            (3, Value::Fixed),
            (4, Value::Fixed)
        ]
    );
}

#[test]
fn truncated_and_invalid_messages_do_not_parse() {
    assert_eq!(fields(&[0x12, 5, b'h']), None, "short bytes");
    assert_eq!(fields(&[0x08, 0x80]), None, "unfinished varint");
    assert_eq!(fields(&[0x0b]), None, "group wire type");
    assert_eq!(fields(&[0x02, 0]), None, "field 0");
    assert_eq!(
        fields(&[0x08; 11].map(|_| 0xff)),
        None,
        "varint over ten bytes"
    );
}
