// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Unit tests for the rules engine.

use super::*;

fn call(tool: &'static str, evidence: Evidence) -> Call<'static> {
    Call {
        agent: Some("claude"),
        actor: None,
        subject_kind: Some(SubjectKind::User),
        provider: Some("anthropic"),
        path: "/mcp/payments",
        method: "tools/call",
        tool: Some(tool),
        evidence,
        mismatch: false,
        risk: 0,
    }
}

fn permit(tools: &[&str]) -> Rule {
    Rule {
        tools: tools.iter().map(|t| (*t).to_owned()).collect(),
        ..Rule::any(Effect::Permit)
    }
}

fn policy(rules: Vec<Rule>) -> Policy {
    Policy {
        rules,
        ..Policy::deny_by_default()
    }
}

#[test]
fn a_permit_allows_and_nothing_else_does_by_default() {
    let p = policy(vec![permit(&["refund"])]);
    assert_eq!(
        p.decide(&call("refund", Evidence::Network)),
        Decision::Allow { high_impact: false }
    );
    assert_eq!(
        p.decide(&call("transfer", Evidence::Network)),
        Decision::Deny("no rule permits the call".into())
    );
}

#[test]
fn a_forbid_wins_over_any_permit() {
    let forbid = Rule {
        tools: vec!["delete_*".into()],
        ..Rule::any(Effect::Forbid)
    };
    let p = policy(vec![permit(&["*"]), forbid]);
    assert_eq!(
        p.decide(&call("delete_account", Evidence::Cryptographic)),
        Decision::Deny("forbidden by rule 2".into())
    );
    assert!(matches!(
        p.decide(&call("read", Evidence::Network)),
        Decision::Allow { .. }
    ));
}

#[test]
fn a_rule_can_demand_cryptographic_evidence() {
    let strict = Rule {
        evidence: Some(Evidence::Cryptographic),
        ..permit(&["transfer"])
    };
    let p = policy(vec![strict]);
    assert!(matches!(
        p.decide(&call("transfer", Evidence::Cryptographic)),
        Decision::Allow { .. }
    ));
    assert!(
        matches!(
            p.decide(&call("transfer", Evidence::Network)),
            Decision::Deny(_)
        ),
        "FR-14: the same call from a network-verified client"
    );
}

#[test]
fn the_d6_baseline_comes_first() {
    let mut p = policy(vec![permit(&["*"])]);
    p.high_impact = vec!["transfer".into()];
    let anonymous = Call {
        agent: None,
        ..call("read", Evidence::Declared)
    };
    assert!(matches!(p.decide(&anonymous), Decision::Deny(why) if why.contains("D6")));
    let with_token = Call {
        agent: Some("claude"),
        ..anonymous.clone()
    };
    assert!(matches!(p.decide(&with_token), Decision::Allow { .. }));
    assert!(matches!(
        p.decide(&call("transfer", Evidence::Network)),
        Decision::Deny(why) if why.contains("high impact")
    ));
    assert_eq!(
        p.decide(&call("transfer", Evidence::Cryptographic)),
        Decision::Allow { high_impact: true }
    );
    p.baseline = false;
    assert!(matches!(p.decide(&anonymous), Decision::Allow { .. }));
}

#[test]
fn patterns_paths_and_missing_values() {
    let scoped = Rule {
        agents: vec!["claude".into()],
        paths: vec!["/mcp".into()],
        methods: vec!["tools/*".into()],
        ..Rule::any(Effect::Permit)
    };
    assert!(scoped.matches(&call("x", Evidence::Network)));
    let elsewhere = Call {
        path: "/mcpx",
        ..call("x", Evidence::Network)
    };
    assert!(!scoped.matches(&elsewhere), "paths match on a / boundary");
    let no_agent = Call {
        agent: None,
        ..call("x", Evidence::Network)
    };
    assert!(!scoped.matches(&no_agent));
    let anyone = Rule {
        agents: vec!["*".into()],
        ..Rule::any(Effect::Permit)
    };
    assert!(anyone.matches(&no_agent), "* matches a missing value");
}

#[test]
fn a_rule_can_forbid_calls_whose_claims_do_not_hold() {
    let forbid = Rule {
        mismatch: Some(true),
        ..Rule::any(Effect::Forbid)
    };
    let p = policy(vec![permit(&["*"]), forbid]);
    let honest = call("read", Evidence::Network);
    let dressed_up = Call {
        mismatch: true,
        ..honest.clone()
    };
    assert!(matches!(p.decide(&honest), Decision::Allow { .. }));
    assert_eq!(
        p.decide(&dressed_up),
        Decision::Deny("forbidden by rule 2".into())
    );
}

#[test]
fn a_rule_can_forbid_risky_calls() {
    let forbid = Rule {
        risk: Some(70),
        ..Rule::any(Effect::Forbid)
    };
    let p = policy(vec![permit(&["*"]), forbid]);
    let calm = Call {
        risk: 69,
        ..call("read", Evidence::Network)
    };
    let risky = Call {
        risk: 70,
        ..calm.clone()
    };
    assert!(matches!(p.decide(&calm), Decision::Allow { .. }));
    assert_eq!(
        p.decide(&risky),
        Decision::Deny("forbidden by rule 2".into())
    );
}

#[test]
fn evidence_orders_and_names_round_trip() {
    assert!(Evidence::Declared < Evidence::Network);
    assert!(Evidence::Network < Evidence::Cryptographic);
    for e in [
        Evidence::Declared,
        Evidence::Network,
        Evidence::Cryptographic,
    ] {
        assert_eq!(Evidence::named(e.name()), Some(e));
    }
    assert_eq!(Evidence::named("strong"), None);
}

#[test]
fn shadow_paths_cover_themselves_and_below_and_high_impact_stays_known() {
    let p = Policy {
        shadow: vec!["/mcp/payments".into()],
        high_impact: vec!["transfer".into()],
        ..policy(Vec::new())
    };
    let on = call("transfer", Evidence::Network);
    let below = Call {
        path: "/mcp/payments/eu",
        ..on.clone()
    };
    let beside = Call {
        path: "/mcp/paymentsx",
        ..on.clone()
    };
    assert!(p.shadowed(&on) && p.shadowed(&below));
    assert!(!p.shadowed(&beside), "on a / boundary");
    assert!(
        matches!(p.decide(&on), Decision::Deny(_)),
        "the decision is unchanged"
    );
    assert!(p.high_impact(&on));
    assert!(!p.high_impact(&call("read", Evidence::Network)));
    assert!(!Policy::deny_by_default().shadowed(&on));
}

#[test]
fn listed_paths_cover_themselves_and_below_and_are_off_by_default() {
    let p = Policy {
        filter_lists: vec!["/mcp/payments".into()],
        ..policy(Vec::new())
    };
    let on = call("transfer", Evidence::Network);
    let below = Call {
        path: "/mcp/payments/eu",
        ..on.clone()
    };
    let beside = Call {
        path: "/mcp/paymentsx",
        ..on.clone()
    };
    assert!(p.filters_lists(&on) && p.filters_lists(&below));
    assert!(!p.filters_lists(&beside), "on a / boundary");
    assert!(!Policy::deny_by_default().filters_lists(&on));
}

#[test]
fn a_tool_for_a_user_needs_a_user_whatever_the_rules_say() {
    let p = Policy {
        user_tools: vec!["send_*".into()],
        default: Effect::Permit,
        ..policy(Vec::new())
    };
    let user = call("send_email", Evidence::Network);
    assert_eq!(p.decide(&user), Decision::Allow { high_impact: false });
    let client = Call {
        subject_kind: Some(SubjectKind::Client),
        ..user.clone()
    };
    let Decision::Deny(why) = p.decide(&client) else {
        panic!("a client-credentials token sent email for nobody");
    };
    assert!(why.contains("subject is client"), "{why}");
    let anonymous = Call {
        agent: None,
        subject_kind: None,
        ..user.clone()
    };
    let Decision::Deny(why) = p.decide(&anonymous) else {
        panic!("a call with no token sent email");
    };
    assert!(why.contains("no token"), "{why}");
    assert_eq!(
        p.decide(&Call {
            subject_kind: Some(SubjectKind::Client),
            ..call("read", Evidence::Network)
        }),
        Decision::Allow { high_impact: false },
        "other tools are not affected"
    );
}

#[test]
fn a_rule_can_name_the_actor_of_a_delegated_call() {
    let forbid = Rule {
        actors: vec!["intern-*".into()],
        ..Rule::any(Effect::Forbid)
    };
    let p = policy(vec![permit(&["*"]), forbid]);
    let direct = call("refund", Evidence::Network);
    assert_eq!(p.decide(&direct), Decision::Allow { high_impact: false });
    let by_intern = Call {
        actor: Some("intern-bot"),
        ..direct.clone()
    };
    assert_eq!(
        p.decide(&by_intern),
        Decision::Deny("forbidden by rule 2".into())
    );
    let by_other = Call {
        actor: Some("ops-bot"),
        ..direct
    };
    assert_eq!(p.decide(&by_other), Decision::Allow { high_impact: false });
}

#[test]
fn subject_kinds_round_trip_their_names() {
    for kind in [SubjectKind::User, SubjectKind::Client] {
        assert_eq!(SubjectKind::named(kind.name()), Some(kind));
    }
    assert_eq!(SubjectKind::named("service"), None);
}

/// An engine that keeps the trait's defaults.
#[derive(Debug)]
struct DecideOnly;

impl PolicyEngine for DecideOnly {
    fn decide(&self, _call: &Call<'_>) -> Decision {
        Decision::Deny("only decides".into())
    }
}

#[test]
fn an_engine_that_only_decides_shadows_marks_and_filters_nothing() {
    let c = call("send_email", Evidence::Network);
    assert_eq!(DecideOnly.decide(&c), Decision::Deny("only decides".into()));
    assert!(!DecideOnly.shadowed(&c));
    assert!(!DecideOnly.high_impact(&c));
    assert!(!DecideOnly.filters_lists(&c));
}
