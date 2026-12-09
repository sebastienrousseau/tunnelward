// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

const BASE: Duration = Duration::from_millis(250);
const CAP: Duration = Duration::from_secs(30);

#[test]
fn delays_stay_between_base_and_cap() {
    let mut b = Backoff::new(BASE, CAP);
    for _ in 0..1000 {
        let d = b.next_delay();
        assert!(d >= BASE && d <= CAP, "{d:?}");
    }
}

#[test]
fn delays_grow_towards_the_cap_then_reset() {
    let mut b = Backoff::new(BASE, CAP);
    // Each delay is at most three times the one before: certain.
    let early: Duration = (0..3).map(|_| b.next_delay()).max().unwrap_or_default();
    assert!(
        early <= BASE * 27,
        "three steps grow at most 3x each: {early:?}"
    );
    // Repeated failures reach the cap. Once a delay is above a third of
    // the cap, the next is above 90% of it with probability ~0.1, so 1000
    // steps miss it with probability below 1e-20.
    let largest: Duration = (0..1000).map(|_| b.next_delay()).max().unwrap_or_default();
    assert!(
        largest >= CAP.mul_f64(0.9),
        "delays approach the cap: {largest:?}"
    );
    b.reset();
    assert!(
        b.next_delay() <= BASE * 3,
        "after a reset delays start low again"
    );
}

#[test]
fn delays_are_spread_not_fixed() {
    let mut b = Backoff::new(BASE, CAP);
    let delays: std::collections::BTreeSet<Duration> = (0..20)
        .map(|_| {
            b.reset();
            b.next_delay()
        })
        .collect();
    assert!(
        delays.len() > 10,
        "jitter gives different delays: {delays:?}"
    );
}

#[test]
fn unit_random_is_in_range() {
    for _ in 0..1000 {
        let r = unit_random();
        assert!((0.0..1.0).contains(&r));
    }
}
