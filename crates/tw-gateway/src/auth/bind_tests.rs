// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn rule(path: &str) -> TokenRule {
    TokenRule {
        path: path.into(),
        sender_constrained: true,
        single_use: false,
    }
}

#[test]
fn the_longest_covering_rule_wins_on_a_slash_boundary() {
    let rules = [rule("/"), rule("/mcp"), rule("/mcp/pay")];
    let found = |p: &str| rule_for(&rules, p).map(|r| r.path.as_str());
    assert_eq!(found("/mcp/pay/x"), Some("/mcp/pay"));
    assert_eq!(found("/mcp/payments"), Some("/mcp"));
    assert_eq!(found("/other"), Some("/"));
    assert_eq!(rule_for(&rules[1..], "/other"), None);
}
