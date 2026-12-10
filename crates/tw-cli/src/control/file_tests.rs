// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn gateway_ids_match_exactly_or_by_prefix() {
    let list = vec![
        "spiffe://example.org/gateway/*".to_owned(),
        "spiffe://other.org/gw".to_owned(),
    ];
    assert!(allowed(&list, "spiffe://example.org/gateway/eu-1"));
    assert!(allowed(&list, "spiffe://other.org/gw"));
    assert!(!allowed(&list, "spiffe://other.org/gw/2"));
    assert!(!allowed(&list, "spiffe://example.org/connector"));
}
