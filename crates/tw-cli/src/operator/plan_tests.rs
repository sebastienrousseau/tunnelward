// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::operator::model::{BindingSpec, Meta, PolicySpec, Resource};

fn gateway() -> Gateway {
    crate::operator::render::tests::gateway(false)
}

fn binding(name: &str, identity: &str, routes: &[&str]) -> Binding {
    Resource {
        metadata: Meta {
            name: name.into(),
            uid: String::new(),
            generation: 1,
        },
        spec: BindingSpec {
            gateway: "edge".into(),
            identity: identity.into(),
            routes: routes.iter().map(|r| (*r).to_owned()).collect(),
        },
    }
}

fn policy(name: &str, text: &str) -> RoutePolicy {
    Resource {
        metadata: Meta {
            name: name.into(),
            uid: String::new(),
            generation: 2,
        },
        spec: PolicySpec {
            gateway: "edge".into(),
            policy: text.into(),
        },
    }
}

fn condition_of(plan: &Plan, path_end: &str) -> Value {
    let found = plan.statuses.iter().find(|s| s.path.ends_with(path_end));
    found.map_or(Value::Null, |s| s.status["conditions"][0].clone())
}

#[test]
fn bindings_become_owners_and_the_policy_sits_beside_the_file() {
    let bindings = [
        binding("a", "spiffe://e.org/a", &["mcp/pay"]),
        binding("b", "spiffe://e.org/b", &["mcp/pay", "mcp/read"]),
    ];
    let plan = plan(
        &gateway(),
        &bindings,
        &[policy("p", "default = \"deny\"\n")],
        "prod",
    );
    let files = plan.files.as_ref().unwrap();
    let table: toml::Table = toml::from_str(&files.gateway).unwrap();
    let owners = table["connectors"]["owners"].as_array().unwrap();
    assert_eq!(owners.len(), 2, "one entry per route");
    assert_eq!(owners[0]["identities"].as_array().map(Vec::len), Some(2));
    assert_eq!(files.policy.as_deref(), Some("default = \"deny\"\n"));
    assert_eq!(
        condition_of(&plan, "/connectorbindings/a")["status"],
        "True"
    );
    assert_eq!(condition_of(&plan, "/routepolicies/p")["status"], "True");
}

#[test]
fn a_bad_binding_or_policy_holds_the_gateway_back_and_says_why() {
    let bad_identity = plan(
        &gateway(),
        &[binding("x", "not-spiffe", &["mcp"])],
        &[],
        "prod",
    );
    assert!(bad_identity.files.is_err());
    assert_eq!(
        condition_of(&bad_identity, "/connectorbindings/x")["reason"],
        "Invalid"
    );
    let bad_policy = plan(
        &gateway(),
        &[],
        &[policy("p", "default = \"maybe\"\n")],
        "prod",
    );
    assert!(bad_policy.files.unwrap_err().contains("RoutePolicy p"));
    let two = plan(
        &gateway(),
        &[],
        &[
            policy("p", "default = \"deny\"\n"),
            policy("q", "default = \"deny\"\n"),
        ],
        "prod",
    );
    assert!(two.files.is_err());
    assert!(
        condition_of(&two, "/routepolicies/q")["message"]
            .as_str()
            .unwrap()
            .contains("keep one")
    );
    let mut broken = gateway();
    broken.spec.config = Some("[listen]\nconnectors = 1\n".into());
    assert!(
        plan(&broken, &[], &[], "prod")
            .files
            .unwrap_err()
            .contains("does not parse")
    );
}

#[test]
fn a_binding_or_policy_naming_no_gateway_says_so() {
    let mut stray = binding("s", "spiffe://e.org/s", &["mcp"]);
    stray.spec.gateway = "gone".into();
    let found = orphans(&[gateway()], &[stray], &[], "prod");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].status["conditions"][0]["reason"], "NoGateway");
}
