// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

const BOUNDS: Bounds = Bounds {
    warmup: 2,
    max_steps: 8,
    max_subjects: 2,
};

#[test]
fn a_new_step_after_the_warmup_is_drift() {
    let b = Baselines::default();
    assert_eq!(b.step("s", "search", &BOUNDS), None);
    assert_eq!(b.step("s", "search", &BOUNDS), None, "within the warm-up");
    assert_eq!(b.step("s", "search", &BOUNDS), None, "a known step");
    assert_eq!(b.step("s", "export", &BOUNDS), Some("search".into()));
    assert_eq!(b.step("s", "search", &BOUNDS), Some("export".into()));
    assert_eq!(b.step("s", "export", &BOUNDS), None, "now known");
    assert_eq!(
        b.recent("s", Duration::from_secs(60)),
        Some(("export".into(), "search".into()))
    );
    assert_eq!(b.recent("s", Duration::ZERO), None, "the window passed");
    assert_eq!(b.recent("t", Duration::from_secs(60)), None);
}

#[test]
fn the_oldest_subject_is_forgotten() {
    let b = Baselines::default();
    for s in ["a", "b", "a", "c"] {
        b.step(s, "t", &BOUNDS);
    }
    assert_eq!(b.len(), 2);
    let inner = b.inner.lock().unwrap();
    assert!(inner.subjects.contains_key("a") && inner.subjects.contains_key("c"));
}
