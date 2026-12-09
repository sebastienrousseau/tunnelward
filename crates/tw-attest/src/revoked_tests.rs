// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn reads_digests_and_comments() {
    let one = "ab".repeat(32);
    let text = format!(
        "# revoked 2026-11-26\n\n{one}  # passmcp run 41\n{}\n",
        one.to_uppercase()
    );
    let revoked = Revoked::parse(&text, 1).unwrap();
    assert_eq!(revoked.len(), 1);
    assert!(!revoked.is_empty());
    assert!(Revoked::default().is_empty());
    assert!(revoked.contains(&[0xab; 32]));
    assert!(!revoked.contains(&[0; 32]));
}

#[test]
fn names_the_bad_line() {
    assert_eq!(
        Revoked::parse("\nabc\n", 10),
        Err("line 2: not a hex SHA-256".into())
    );
    assert!(Revoked::parse(&"0".repeat(62), 10).is_err());
    let two = format!("{}\n{}\n", "ab".repeat(32), "cd".repeat(32));
    assert_eq!(Revoked::parse(&two, 1), Err("more than 1 digests".into()));
    assert_eq!(Revoked::parse(&two, 2).map(|r| r.len()), Ok(2));
}
