// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn route_claims() {
    for ok in [
        "mcp",
        "mcp/payments",
        "a/b/c/d/e/f/g/h",
        "0x-1",
        &"a".repeat(63),
    ] {
        assert!(is_route(ok), "{ok}");
    }
    let long = ["abc"; 64].join("/");
    let too_long = format!("{}/{}", "a".repeat(63), "b".repeat(200));
    for bad in [
        "",
        "/",
        "mcp/",
        "/mcp",
        "mcp//x",
        "MCP",
        "-mcp",
        "mcp/pay ments",
        "a/b/c/d/e/f/g/h/i",
        &"a".repeat(64),
        &long,
        &too_long,
        "mcp/é",
    ] {
        assert!(!is_route(bad), "{bad}");
    }
}

#[test]
fn spiffe_ids() {
    for ok in [
        "spiffe://example.org/ns/prod/sa/payments",
        "spiffe://a/b",
        "spiffe://t-d_1.x/A.b-c_D",
    ] {
        assert!(is_spiffe_id(ok), "{ok}");
    }
    let long = format!("spiffe://example.org/{}", "a".repeat(2048));
    for bad in [
        "",
        "spiffe://",
        "spiffe://example.org",
        "spiffe://example.org/",
        "spiffe://Example.org/x",
        "spiffe://example.org/a//b",
        "spiffe://example.org/./x",
        "spiffe://example.org/../x",
        "spiffe://example.org/x?q",
        "spiffe://user@example.org/x",
        "spiffe://example.org:443/x",
        "https://example.org/x",
        "SPIFFE://example.org/x",
        &long,
    ] {
        assert!(!is_spiffe_id(bad), "{bad}");
    }
}

#[test]
fn catch_all_route() {
    assert!(is_route("*"));
    for bad in ["*/x", "mcp/*", "**", "* "] {
        assert!(!is_route(bad), "{bad}");
    }
}

#[test]
fn domains() {
    let label63 = "a".repeat(63);
    let long_ok = [label63.as_str(); 3].join(".") + "." + &"b".repeat(61);
    for ok in [
        "localhost",
        "mcp.example.org",
        "*.example.org",
        "a-1.b2.c",
        long_ok.as_str(),
    ] {
        assert!(is_domain(ok), "{ok}");
    }
    let too_long = long_ok.clone() + "c";
    let label64 = "a".repeat(64) + ".org";
    for bad in [
        "",
        ".",
        "example.org.",
        ".example.org",
        "Example.org",
        "-a.org",
        "a-.org",
        "a..org",
        "*.org",
        "*",
        "a.*.org",
        "*.*.org",
        "x*.example.org",
        "exa mple.org",
        "é.org",
        "example.org:443",
        too_long.as_str(),
        label64.as_str(),
    ] {
        assert!(!is_domain(bad), "{bad}");
    }
}

#[test]
fn duplicates() {
    let r = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(has_no_duplicates(&r(&["a", "b"])));
    assert!(!has_no_duplicates(&r(&["a", "b", "a"])));
}
