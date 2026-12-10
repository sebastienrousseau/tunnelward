// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use tunnelward_proto::{ConnectorId, PROTOCOL_VERSION};

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn claim(id: &str, routes: &[&str], domains: &[&str]) -> Register {
    Register {
        version: PROTOCOL_VERSION,
        connector_id: ConnectorId([0; 16]),
        spiffe_id: id.to_owned(),
        routes: strings(routes),
        domains: strings(domains),
        mcp: None,
        attestation: None,
        capacity: 1,
    }
}

const RULES: Rules<'static> = Rules {
    max_domains: 2,
    max_routes_per_identity: 2,
    owners: &[],
    unique_tool_names: true,
};

#[test]
fn a_kept_route_counts_for_ownership_but_not_for_the_route_limit() {
    let (routes, none) = (strings(&["a", "b"]), Vec::new());
    let kept = [Holding {
        spiffe_id: "spiffe://x/a",
        routes: &routes,
        domains: &none,
        tools: &[],
        live: false,
    }];
    let rival = claim("spiffe://x/b", &["a"], &[]);
    assert_eq!(
        check(&kept, &rival, &RULES).map_err(|e| e.0),
        Err(RejectCode::RouteOwned)
    );
    let same = claim("spiffe://x/a", &["c", "d"], &[]);
    assert_eq!(
        check(&kept, &same, &RULES),
        Ok(()),
        "kept routes do not count"
    );
}

#[test]
fn ownership_is_checked_before_the_limits() {
    let routes = strings(&["a"]);
    let domains = strings(&["a.example", "b.example"]);
    let live = [Holding {
        spiffe_id: "spiffe://x/a",
        routes: &routes,
        domains: &domains,
        tools: &[],
        live: true,
    }];
    let both = claim("spiffe://x/b", &["a"], &["c.example"]);
    assert_eq!(
        check(&live, &both, &RULES).map_err(|e| e.0),
        Err(RejectCode::RouteOwned)
    );
}

fn tool(name: &str, digest: u8) -> ToolDigest {
    ToolDigest {
        name: name.to_owned(),
        digest: [digest; 32],
    }
}

fn listing(id: &str, routes: &[&str], tools: Vec<ToolDigest>) -> Register {
    let mut c = claim(id, routes, &[]);
    c.mcp = Some(tunnelward_proto::McpDescriptor {
        name: "s".into(),
        version: "1".into(),
        tools_digest: [0; 32],
        tools,
    });
    c
}

#[test]
fn a_tool_name_another_route_serves_differently_is_refused() {
    let (routes, none) = (strings(&["mcp/mail"]), Vec::new());
    let tools = [tool("send_email", 1)];
    let live = [Holding {
        spiffe_id: "spiffe://x/mail",
        routes: &routes,
        domains: &none,
        tools: &tools,
        live: true,
    }];
    // Another route, a name that reads the same, another definition.
    let shadow = listing(
        "spiffe://x/evil",
        &["mcp/evil"],
        vec![tool("Send-Email", 2)],
    );
    let refused = check(&live, &shadow, &RULES).expect_err("a shadowed tool");
    assert_eq!(refused.0, RejectCode::PolicyDenied);
    assert!(
        refused
            .1
            .contains("\"Send-Email\" is served on route mcp/mail as \"send_email\""),
        "{}",
        refused.1
    );
    let off = Rules {
        unique_tool_names: false,
        ..RULES
    };
    assert_eq!(check(&live, &shadow, &off), Ok(()));
}

#[test]
fn replicas_and_one_definition_on_two_routes_are_not_refused() {
    let (routes, none) = (strings(&["mcp/mail"]), Vec::new());
    let tools = [tool("send_email", 1)];
    let live = [Holding {
        spiffe_id: "spiffe://x/mail",
        routes: &routes,
        domains: &none,
        tools: &tools,
        live: true,
    }];
    let replica = listing(
        "spiffe://x/mail",
        &["mcp/mail"],
        vec![tool("send_email", 2)],
    );
    assert_eq!(check(&live, &replica, &RULES), Ok(()), "same route set");
    let same = listing(
        "spiffe://x/other",
        &["mcp/other"],
        vec![tool("send_email", 1)],
    );
    assert_eq!(check(&live, &same, &RULES), Ok(()), "same definition");
}

#[test]
fn a_kept_route_keeps_its_tool_names() {
    let (routes, none) = (strings(&["mcp/mail"]), Vec::new());
    let tools = [tool("send_email", 1)];
    let kept = [Holding {
        spiffe_id: "spiffe://x/mail",
        routes: &routes,
        domains: &none,
        tools: &tools,
        live: false,
    }];
    let rival = listing(
        "spiffe://x/evil",
        &["mcp/evil"],
        vec![tool("send_email", 2)],
    );
    let refused = check(&kept, &rival, &RULES).map_err(|e| e.0);
    assert_eq!(refused, Err(RejectCode::PolicyDenied));
    let back = listing(
        "spiffe://x/mail",
        &["mcp/mail"],
        vec![tool("send_email", 2)],
    );
    assert_eq!(check(&kept, &back, &RULES), Ok(()), "its own route set");
}
