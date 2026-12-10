// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn roles() -> Roles {
    toml::from_str("viewer = [\"v\"]\noperator = [\"o\"]\nadmin = [\"a\"]\n").unwrap()
}

fn caller(claims: &str) -> Caller {
    let mut caller = Caller::default();
    caller.claims = serde_json::from_str(claims).unwrap();
    caller
}

#[test]
fn the_highest_listed_group_wins() {
    let roles = roles();
    assert_eq!(
        roles.of(&caller(r#"{"groups":["v","a"]}"#)),
        Some(Role::Admin)
    );
    assert_eq!(roles.of(&caller(r#"{"groups":"o"}"#)), Some(Role::Operator));
    assert_eq!(roles.of(&caller(r#"{"groups":["v"]}"#)), Some(Role::Viewer));
    assert_eq!(roles.of(&caller(r#"{"groups":["x"]}"#)), None);
    assert_eq!(
        roles.of(&caller(r#"{"roles":["a"]}"#)),
        None,
        "another claim"
    );
    assert!(Role::Admin > Role::Operator && Role::Operator > Role::Viewer);
}

#[test]
fn the_claim_is_configurable_and_an_empty_section_is_a_problem() {
    let roles: Roles = toml::from_str("claim = \"roles\"\nadmin = [\"a\"]\n").unwrap();
    assert_eq!(roles.of(&caller(r#"{"roles":["a"]}"#)), Some(Role::Admin));
    let empty: Roles = toml::from_str("").unwrap();
    assert!(empty.problem().is_some());
    assert!(roles.problem().is_none());
}
