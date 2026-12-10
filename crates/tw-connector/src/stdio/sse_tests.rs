// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn events_carry_their_id_and_data() {
    assert_eq!(
        format(&(7, r#"{"jsonrpc":"2.0"}"#.into())),
        Bytes::from_static(b"id: 7\ndata: {\"jsonrpc\":\"2.0\"}\n\n")
    );
}
