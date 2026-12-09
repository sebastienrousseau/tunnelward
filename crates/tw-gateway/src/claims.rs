// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Whether a registration's claims fit beside what the gateway already
//! holds: the domain cap, route ownership (FR-3), the routes one
//! identity may claim, and tool names served on one route set only
//! (ADR 0019). The registry calls [`check`] under its lock, with every
//! connection, kept route and admission in progress.

use std::collections::{BTreeSet, HashMap, HashSet};

use tunnelward_mcp::inspect::{name_key, quoted_name};
use tunnelward_proto::{Register, RejectCode, ToolDigest};

use crate::RouteOwner;

/// What one connection, kept route or admission in progress holds.
pub(crate) struct Holding<'a> {
    pub(crate) spiffe_id: &'a str,
    pub(crate) routes: &'a [String],
    pub(crate) domains: &'a [String],
    /// The tools its server listed (`tw/2` only), kept with its routes.
    pub(crate) tools: &'a [ToolDigest],
    /// Connected or being admitted; kept routes are not live.
    pub(crate) live: bool,
}

/// The limits and owners a claim is checked against.
pub(crate) struct Rules<'a> {
    pub(crate) max_domains: u32,
    pub(crate) max_routes_per_identity: u16,
    pub(crate) owners: &'a [RouteOwner],
    /// Whether a tool name may be served on one route set only.
    pub(crate) unique_tool_names: bool,
}

/// A refusal: its code and the reason sent with it.
pub(crate) type Refusal = (RejectCode, String);

/// `Ok` when `claim` fits beside `held` under `rules`.
pub(crate) fn check(
    held: &[Holding<'_>],
    claim: &Register,
    rules: &Rules<'_>,
) -> Result<(), Refusal> {
    owned_elsewhere(held, claim, rules.owners)?;
    routes_per_identity(held, claim, rules.max_routes_per_identity)?;
    domains_per_gateway(held, claim, rules.max_domains)?;
    if rules.unique_tool_names {
        tools_elsewhere(held, claim)?;
    }
    Ok(())
}

/// The key a tool name is compared by; a name the checks refuse is its
/// own key.
fn key(name: &str) -> String {
    name_key(name).unwrap_or_else(|_| name.to_owned())
}

/// Refuses a claim listing a tool that a holding on another route set,
/// live or kept, serves with another definition: two tools an agent
/// could not tell apart (ADR 0019). Replicas of one route set, and one
/// definition on several, are not refused.
fn tools_elsewhere(held: &[Holding<'_>], claim: &Register) -> Result<(), Refusal> {
    let Some(mcp) = &claim.mcp else {
        return Ok(());
    };
    let mine: BTreeSet<&str> = claim.routes.iter().map(String::as_str).collect();
    let mut served: HashMap<String, (&ToolDigest, &[String])> = HashMap::new();
    for h in held {
        let theirs: BTreeSet<&str> = h.routes.iter().map(String::as_str).collect();
        if theirs != mine {
            for tool in h.tools {
                served.entry(key(&tool.name)).or_insert((tool, h.routes));
            }
        }
    }
    let clash = mcp.tools.iter().find_map(|tool| {
        let (theirs, routes) = served.get(&key(&tool.name))?;
        (theirs.digest != tool.digest).then_some((tool, *theirs, *routes))
    });
    match clash {
        None => Ok(()),
        Some((tool, theirs, routes)) => Err((
            RejectCode::PolicyDenied,
            format!(
                "tool {} is served on route {} as {} with another definition (ADR 0019)",
                quoted_name(&tool.name),
                routes.join(", "),
                quoted_name(&theirs.name)
            ),
        )),
    }
}

/// Refuses a route that a configured owner list or another identity's
/// holding (live or kept) gives to someone else.
fn owned_elsewhere(
    held: &[Holding<'_>],
    claim: &Register,
    owners: &[RouteOwner],
) -> Result<(), Refusal> {
    let me = claim.spiffe_id.as_str();
    for route in &claim.routes {
        let allowed = match owners.iter().find(|o| &o.route == route) {
            Some(owner) => owner.identities.iter().any(|id| id == me),
            None => !held
                .iter()
                .any(|h| h.spiffe_id != me && h.routes.contains(route)),
        };
        if !allowed {
            let reason = format!("route {route:?} belongs to another identity");
            return Err((RejectCode::RouteOwned, reason));
        }
    }
    Ok(())
}

/// Refuses a claim that takes its identity past `max` distinct routes
/// across its live connections.
fn routes_per_identity(held: &[Holding<'_>], claim: &Register, max: u16) -> Result<(), Refusal> {
    let me = claim.spiffe_id.as_str();
    let mut routes: HashSet<&str> = held
        .iter()
        .filter(|h| h.live && h.spiffe_id == me)
        .flat_map(|h| h.routes.iter().map(String::as_str))
        .collect();
    routes.extend(claim.routes.iter().map(String::as_str));
    if routes.len() > usize::from(max) {
        let reason = format!(
            "{me} would claim {} routes; the limit is {max}",
            routes.len()
        );
        return Err((RejectCode::Invalid, reason));
    }
    Ok(())
}

/// Refuses a claim that takes the gateway past `max` distinct domains,
/// kept routes included.
fn domains_per_gateway(held: &[Holding<'_>], claim: &Register, max: u32) -> Result<(), Refusal> {
    let mut domains: HashSet<&str> = held
        .iter()
        .flat_map(|h| h.domains.iter().map(String::as_str))
        .collect();
    domains.extend(claim.domains.iter().map(String::as_str));
    if domains.len() > usize::try_from(max).unwrap_or(usize::MAX) {
        let reason = format!("the gateway already serves its maximum of {max} domains");
        return Err((RejectCode::Overloaded, reason));
    }
    Ok(())
}

#[cfg(test)]
#[path = "claims_tests.rs"]
mod tests;
