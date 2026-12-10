// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use std::time::Duration;

#[test]
fn a_block_ends_and_the_soonest_gives_way() {
    let blocks = Blocks::default();
    let now = Instant::now();
    let hour = now + Duration::from_secs(3600);
    blocks.block("a".into(), hour, 2);
    blocks.block("b".into(), hour + Duration::from_secs(1), 2);
    assert!(blocks.is_blocked("a", now));
    assert!(!blocks.is_blocked("a", hour), "ended");
    blocks.block("c".into(), hour + Duration::from_secs(2), 2);
    assert!(!blocks.is_blocked("a", now), "gave way at capacity");
    assert!(blocks.is_blocked("b", now) && blocks.is_blocked("c", now));
}
