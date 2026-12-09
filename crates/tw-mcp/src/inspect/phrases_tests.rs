// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{maybe, one};

#[test]
fn a_slot_is_required_unless_it_is_a_maybe() {
    assert!(!one(&["a"]).optional);
    assert!(maybe(&["a"]).optional);
}
