// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn auth(resource: &str) -> AgentAuth {
    AgentAuth::new(resource, Vec::new())
}

#[test]
fn metadata_paths_follow_rfc_9728() {
    let root = auth("https://mcp.example.org");
    assert_eq!(metadata_path(&root), WELL_KNOWN);
    assert_eq!(
        metadata_url(&root),
        format!("https://mcp.example.org{WELL_KNOWN}")
    );
    let nested = auth("https://gw.example.org/mcp/");
    assert_eq!(metadata_path(&nested), format!("{WELL_KNOWN}/mcp"));
    assert_eq!(
        metadata_url(&nested),
        format!("https://gw.example.org{WELL_KNOWN}/mcp")
    );
}

#[test]
fn tokens_are_found_once_with_their_scheme() {
    let mut headers = HeaderMap::new();
    assert_eq!(presented(&headers), Err(Denial::Missing));
    headers.insert(AUTHORIZATION, http::HeaderValue::from_static("bearer abc"));
    assert_eq!(presented(&headers), Ok((bind::Scheme::Bearer, "abc")));
    headers.insert(AUTHORIZATION, http::HeaderValue::from_static("DPoP abc"));
    assert_eq!(presented(&headers), Ok((bind::Scheme::Dpop, "abc")));
    headers.insert(AUTHORIZATION, http::HeaderValue::from_static("Basic abc"));
    assert_eq!(presented(&headers), Err(Denial::Missing));
    headers.append(AUTHORIZATION, http::HeaderValue::from_static("Bearer x"));
    assert!(matches!(presented(&headers), Err(Denial::Invalid(_))));
}

#[test]
fn challenges_name_the_metadata_and_the_error() {
    let mut a = auth("https://gw");
    a.scopes = vec!["mcp".into(), "read".into()];
    let url = format!("resource_metadata=\"https://gw{WELL_KNOWN}\"");
    assert_eq!(challenge(&a, &Denial::Missing), format!("Bearer {url}"));
    assert!(challenge(&a, &Denial::Scope).contains("insufficient_scope\", scope=\"mcp read\""));
    assert!(challenge(&a, &Denial::Invalid("x")).starts_with("Bearer error=\"invalid_token\""));
}
