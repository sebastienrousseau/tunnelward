// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn reasons_are_made_printable_and_short() {
    assert_eq!(printable("bad\u{1b}[2Jframe\n"), "bad?[2Jframe?");
    let long = "é".repeat(MAX_REASON_LEN);
    let cut = printable(&long);
    assert!(cut.len() <= MAX_REASON_LEN && cut.chars().all(|c| c == 'é'));
}
