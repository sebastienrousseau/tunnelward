// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn searches_beyond_the_limit_wait_for_a_slot() {
    let mut admin = AdminConfig {
        console_searches: 1,
        ..AdminConfig::default()
    };
    let first = admin.slot();
    assert!(first.is_some());
    assert!(admin.slot().is_none(), "one at a time");
    drop(first);
    assert!(admin.slot().is_some(), "the slot is given back");
    admin.console_searches = 0;
    assert!(admin.slot().is_some(), "0 means 1");
}
