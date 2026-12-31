// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn a_name_holds_no_sign_that_hides_or_turns_letters() {
    assert_eq!(readable(" Cla\u{202e}ude\n\u{200b}\u{e0041} "), "Claude");
    assert_eq!(readable(&"x".repeat(90)).len(), 40);
}
