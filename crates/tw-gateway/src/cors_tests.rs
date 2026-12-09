// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn rules_cover_paths_on_slash_boundaries() {
    let rule = CorsRule::new("/mcp", vec![]);
    assert!(rule.covers("/mcp") && rule.covers("/mcp/x"));
    assert!(!rule.covers("/mcpx") && !rule.covers("/other"));
    assert!(CorsRule::new("/", vec![]).covers("/anything"));
}

#[test]
fn the_longest_rule_wins() {
    let rules = [
        CorsRule::new("/", vec!["https://a".into()]),
        CorsRule::new("/mcp/private", vec![]),
    ];
    assert_eq!(
        rule(&rules, "/mcp/private/x").map(|r| r.path.as_str()),
        Some("/mcp/private")
    );
    assert_eq!(
        rule(&rules, "/mcp/public").map(|r| r.path.as_str()),
        Some("/")
    );
}
