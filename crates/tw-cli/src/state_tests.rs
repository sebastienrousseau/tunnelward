// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn section(url: &str) -> Section {
    Section {
        url: url.into(),
        password_env: None,
        ca: None,
        gateways: Some(3),
    }
}

#[test]
fn a_store_url_checks_and_keeps_the_gateway_count() {
    let mut problems = Problems::new();
    let checked = check(
        Path::new("."),
        &section("redis://127.0.0.1:6379"),
        &mut problems,
    );
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(checked.map(|c| c.gateways), Some(3));
}

#[test]
fn a_bad_url_a_missing_password_and_no_gateways_are_problems() {
    let mut problems = Problems::new();
    let mut bad = section("redis://user:pw@h:1");
    let _none = check(Path::new("."), &bad, &mut problems);
    assert!(
        problems.iter().any(|p| p.contains("[state] url")),
        "{problems:?}"
    );
    bad = section("redis://h:1");
    bad.password_env = Some("TUNNELWARD_TEST_UNSET_PASSWORD".into());
    bad.gateways = Some(0);
    let mut problems = Problems::new();
    let _none = check(Path::new("."), &bad, &mut problems);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("gateways: give at least 1"))
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("TUNNELWARD_TEST_UNSET_PASSWORD is not set"))
    );
}
