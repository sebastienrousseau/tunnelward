// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// The ids are a promise: a report names them, and tools key on
/// them. This list only grows; a changed or removed line here breaks
/// conformance 1.0.
#[test]
fn check_ids_never_change() {
    let ids: Vec<(&str, &str)> = CHECKS.iter().map(|c| (c.id, c.name)).collect();
    assert_eq!(
        ids,
        [
            ("TWC-001", "alpn"),
            ("TWC-002", "malformed"),
            ("TWC-003", "oversized"),
            ("TWC-004", "version"),
            ("TWC-005", "identity"),
            ("TWC-006", "register"),
        ]
    );
    assert_eq!(check("version").id, "TWC-004");
    assert_eq!(check("nothing").id, "TWC-000");
}
