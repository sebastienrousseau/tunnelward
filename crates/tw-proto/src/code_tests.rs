// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn numbers_are_stable_and_round_trip() {
    for (i, code) in ALL.into_iter().enumerate() {
        let n = u16::from(code);
        assert_eq!(usize::from(n), i + 1, "{code:?} keeps its number");
        assert_eq!(RejectCode::try_from(n), Ok(code));
    }
    assert_eq!(RejectCode::try_from(0), Err(UnknownCode(0)));
    assert_eq!(RejectCode::try_from(12), Err(UnknownCode(12)));
}

#[test]
fn ids_carry_the_number() {
    for code in ALL {
        assert_eq!(code.id(), format!("TW-R{:03}", u16::from(code)));
    }
    assert_eq!(
        RejectCode::RouteOwned.docs_url(),
        format!("{ERROR_DOCS}#tw-r004")
    );
}
