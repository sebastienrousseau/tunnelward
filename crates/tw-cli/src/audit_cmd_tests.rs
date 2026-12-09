// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn times_print_as_rfc_3339() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(rfc3339(1_796_766_813_250), "2026-12-08T21:53:33.250Z");
    let back = tunnelward_attest::parse_rfc3339("2026-12-08T21:53:33Z");
    assert_eq!(back, Some(1_796_766_813));
}
