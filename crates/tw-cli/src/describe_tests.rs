// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn parsed(text: &str) -> Describe {
    let part: DescribePart = toml::from_str(text).expect("parses");
    let mut problems = Vec::new();
    let d = describe(&part, &mut problems);
    assert_eq!(problems, Vec::<String>::new());
    d
}

#[test]
fn the_checks_default_to_refusing_all_but_links() {
    let d = parsed("");
    assert_eq!(d.path, "/mcp");
    assert_eq!(d.checks, Checks::default());
    assert_eq!(d.checks.action(Kind::Url), Action::Report);
    assert_eq!(d.checks.action(Kind::Instruction), Action::Refuse);
}

#[test]
fn each_kind_can_be_set() {
    let d = parsed(
        "[checks]\nurls = \"allow\"\ninstructions = \"report\"\nhidden_unicode = \"refuse\"",
    );
    assert_eq!(d.checks.action(Kind::Url), Action::Allow);
    assert_eq!(d.checks.action(Kind::Instruction), Action::Report);
    assert_eq!(d.checks.action(Kind::Encoded), Action::Refuse);
}

#[test]
fn the_result_checks_are_on_with_their_own_defaults() {
    let d = parsed("");
    assert_eq!(d.results, Some(ResultChecks::default()));
    let r = parsed("[results]\nmax_bytes = 4096\nurls = \"report\"\nencoded = \"refuse\"");
    let r = r.results.expect("on");
    assert_eq!(r.max_bytes(), 4096);
    assert_eq!(r.checks().action(Kind::Url), Action::Report);
    assert_eq!(r.checks().action(Kind::Encoded), Action::Refuse);
    assert_eq!(r.checks().action(Kind::Instruction), Action::Refuse);
    assert_eq!(r.checks().action(Kind::Name), Action::Allow);
    assert_eq!(parsed("[results]\nenabled = false").results, None);
}

#[test]
fn a_zero_result_limit_or_unknown_key_is_refused() {
    let part: DescribePart = toml::from_str("[results]\nmax_bytes = 0").expect("parses");
    let mut problems = Vec::new();
    let _ = describe(&part, &mut problems);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(toml::from_str::<DescribePart>("[results]\nlimit = 1").is_err());
}

#[test]
fn an_unknown_kind_or_action_is_refused() {
    assert!(toml::from_str::<DescribePart>("[checks]\nlinks = \"allow\"").is_err());
    assert!(toml::from_str::<DescribePart>("[checks]\nurls = \"warn\"").is_err());
}
