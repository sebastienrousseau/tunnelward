// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn route_claims_match_on_segment_boundaries() {
    assert_eq!(route_score("mcp/echo", "/mcp/echo"), Some(9));
    assert_eq!(route_score("mcp/echo", "/mcp/echo/x/y"), Some(9));
    assert_eq!(route_score("mcp", "/mcp/echo"), Some(4));
    assert_eq!(route_score("mcp/echo", "/mcp/echoes"), None);
    assert_eq!(route_score("mcp/echo", "/mcp"), None);
    assert_eq!(route_score("*", "/anything"), Some(0));
}

#[test]
fn domains_match_exactly_or_by_wildcard() {
    let d = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(domain_matches(&[], None));
    assert!(domain_matches(&[], Some("x.org")));
    assert!(domain_matches(
        &d(&["mcp.example.org"]),
        Some("mcp.example.org")
    ));
    assert!(!domain_matches(&d(&["mcp.example.org"]), Some("evil.org")));
    assert!(!domain_matches(&d(&["mcp.example.org"]), None));
    assert!(domain_matches(
        &d(&["*.example.org"]),
        Some("a.b.example.org")
    ));
    assert!(!domain_matches(&d(&["*.example.org"]), Some("example.org")));
    assert!(!domain_matches(
        &d(&["*.example.org"]),
        Some("badexample.org")
    ));
}
