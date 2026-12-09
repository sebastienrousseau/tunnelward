// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Tunnelward per-tool policy (FR-4): which agent may make which MCP call
//! on which route, given how well the gateway knows who sent it (FR-14).
//!
//! A [`Policy`] is a list of [`Rule`]s, each permitting or forbidding the
//! calls it matches. A forbid that matches wins; otherwise a permit that
//! matches allows the call; otherwise the policy's default applies.
//! Before any rule, the D6 baseline applies: every call needs at least a
//! provider-range match or a valid token, and a tool marked high impact
//! needs cryptographic evidence. A tool marked as acting for a user
//! needs a token whose subject is a user, not a client acting for itself
//! (ADR 0021).
//!
//! The engine is behind [`PolicyEngine`], so another one (Cedar, once its
//! dependencies are audited) can stand in without the gateway changing.

/// How a call's sender is known, weakest first (FR-14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Evidence {
    /// Only what the client says about itself: `User-Agent`, MCP
    /// `clientInfo`.
    Declared,
    /// What the gateway's own socket saw, checked against published
    /// data: the client address inside a provider's egress range.
    Network,
    /// Signed or key-bound: a `DPoP`- or certificate-bound token, a
    /// verified Web Bot Auth signature. Forging it needs a stolen key.
    Cryptographic,
}

impl Evidence {
    /// The level named `name`: `declared`, `network` or `cryptographic`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "declared" => Some(Self::Declared),
            "network" => Some(Self::Network),
            "cryptographic" => Some(Self::Cryptographic),
            _ => None,
        }
    }

    /// The level's name, as [`Evidence::named`] reads it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Network => "network",
            Self::Cryptographic => "cryptographic",
        }
    }
}

/// Whom a token's subject (`sub`) names (ADR 0021). The default is
/// [`SubjectKind::Client`], which no tool that acts for a user accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SubjectKind {
    /// A person, signed in at the authorisation server.
    User,
    /// A client acting for itself: a client-credentials token.
    #[default]
    Client,
}

impl SubjectKind {
    /// The kind named `name`: `user` or `client`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "user" => Some(Self::User),
            "client" => Some(Self::Client),
            _ => None,
        }
    }

    /// The kind's name, as [`SubjectKind::named`] reads it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Client => "client",
        }
    }
}

/// One call, as the gateway sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call<'a> {
    /// The agent's `client_id` from a valid token, if it presented one.
    pub agent: Option<&'a str>,
    /// Who acts for the subject, when the token is delegated (RFC 8693
    /// `act`): the current actor's `sub`, else its `client_id`.
    pub actor: Option<&'a str>,
    /// Whom the token's subject names; `None` without a token.
    pub subject_kind: Option<SubjectKind>,
    /// The provider the request was tagged with, if any.
    pub provider: Option<&'a str>,
    /// The request path.
    pub path: &'a str,
    /// The JSON-RPC method (`tools/call`), or `http:<METHOD>` for a
    /// request that is not JSON-RPC.
    pub method: &'a str,
    /// The tool, for `tools/call`.
    pub tool: Option<&'a str>,
    /// How well the sender is known.
    pub evidence: Evidence,
    /// The request claims something the evidence does not back, such as
    /// a `User-Agent` naming a provider the gateway did not see (FR-14).
    pub mismatch: bool,
    /// The request's risk score, 0 to 100 (FR-16); 0 with no scoring.
    pub risk: u8,
}

/// What a rule does to the calls it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Allow, unless a forbid also matches.
    Permit,
    /// Deny, whatever else matches.
    Forbid,
}

/// One rule. An empty list matches anything; a pattern is exact, `*`, or
/// ends in `*` to match a prefix. Paths match on a `/` boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What the rule does.
    pub effect: Effect,
    /// Agents' `client_id`s; a call with no token matches only an empty
    /// list or `*`.
    pub agents: Vec<String>,
    /// Actors of a delegated token (RFC 8693 `act`); a call that is not
    /// delegated matches only an empty list or `*`.
    pub actors: Vec<String>,
    /// Provider tags.
    pub providers: Vec<String>,
    /// Paths: each covers itself and everything under it.
    pub paths: Vec<String>,
    /// JSON-RPC methods.
    pub methods: Vec<String>,
    /// Tool names.
    pub tools: Vec<String>,
    /// The least evidence a call needs for the rule to match.
    pub evidence: Option<Evidence>,
    /// Matches only calls with (`true`) or without (`false`) a mismatch
    /// between claims and evidence; `None` matches either.
    pub mismatch: Option<bool>,
    /// Matches only calls whose risk score is this or more (FR-16);
    /// `None` matches any score.
    pub risk: Option<u8>,
}

impl Rule {
    /// A rule with `effect` that matches every call.
    #[must_use]
    pub fn any(effect: Effect) -> Self {
        Self {
            effect,
            agents: Vec::new(),
            actors: Vec::new(),
            providers: Vec::new(),
            paths: Vec::new(),
            methods: Vec::new(),
            tools: Vec::new(),
            evidence: None,
            mismatch: None,
            risk: None,
        }
    }

    /// Whether the rule covers `call`.
    #[must_use]
    pub fn matches(&self, call: &Call<'_>) -> bool {
        self.names(call) && self.judges(call)
    }

    /// Whether the call's agent, provider, path, method and tool are
    /// ones the rule names.
    fn names(&self, call: &Call<'_>) -> bool {
        any_of(&self.agents, call.agent, glob)
            && any_of(&self.actors, call.actor, glob)
            && any_of(&self.providers, call.provider, glob)
            && any_of(&self.paths, Some(call.path), covers)
            && any_of(&self.methods, Some(call.method), glob)
            && any_of(&self.tools, call.tool, glob)
    }

    /// Whether the call's evidence, mismatch and risk meet the rule.
    fn judges(&self, call: &Call<'_>) -> bool {
        self.evidence.is_none_or(|least| call.evidence >= least)
            && self.mismatch.is_none_or(|m| m == call.mismatch)
            && self.risk.is_none_or(|least| call.risk >= least)
    }
}

/// Whether `patterns` (empty: anything) let `value` through. A missing
/// value passes only an empty list or `*`.
fn any_of(patterns: &[String], value: Option<&str>, test: fn(&str, &str) -> bool) -> bool {
    patterns.is_empty()
        || patterns
            .iter()
            .any(|p| p == "*" || value.is_some_and(|v| test(p, v)))
}

/// `pattern` is exact, or ends in `*` for a prefix.
fn glob(pattern: &str, value: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => value.starts_with(prefix),
        None => pattern == value,
    }
}

/// `base` covers `path` and everything under it on a `/` boundary.
fn covers(base: &str, path: &str) -> bool {
    let base = base.trim_end_matches('/');
    base.is_empty()
        || path == base
        || path
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// A decision and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The call may proceed. `high_impact` says it needs an idempotency
    /// key (FR-13).
    Allow {
        /// The tool is marked high impact.
        high_impact: bool,
    },
    /// The call is refused, with a sentence saying why.
    Deny(String),
}

/// Decides calls.
pub trait PolicyEngine: Send + Sync + std::fmt::Debug {
    /// The decision for `call`.
    fn decide(&self, call: &Call<'_>) -> Decision;

    /// Whether `call` is on a path in shadow mode: a denial there is
    /// recorded in the audit log and the call goes on. None by default.
    fn shadowed(&self, call: &Call<'_>) -> bool {
        let _ = call;
        false
    }

    /// Whether `call` is to a high-impact tool, whatever the decision: a
    /// call shadow mode lets through keeps the idempotency key and the
    /// approval a high-impact tool needs. None by default.
    fn high_impact(&self, call: &Call<'_>) -> bool {
        let _ = call;
        false
    }

    /// Whether `call`, a `tools/list`, is on a path whose lists hold only
    /// the tools the caller may call (ADR 0022). None by default.
    fn filters_lists(&self, call: &Call<'_>) -> bool {
        let _ = call;
        false
    }
}

/// The in-house rules engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The rules, in any order: forbid wins.
    pub rules: Vec<Rule>,
    /// What applies when no rule matches.
    pub default: Effect,
    /// Tools marked high impact (patterns as in [`Rule`]): they need
    /// cryptographic evidence and an idempotency key.
    pub high_impact: Vec<String>,
    /// Tools that act for a user (patterns as in [`Rule`]): a call to one
    /// needs a token whose subject is a user, whatever the rules and the
    /// baseline say. A client-credentials token, or no token, is denied.
    pub user_tools: Vec<String>,
    /// Apply the D6 baseline before the rules.
    pub baseline: bool,
    /// Paths in shadow mode (each covers itself and everything under
    /// it): calls the policy would deny there are forwarded, and the
    /// audit log records why they would have been denied. For trying a
    /// stricter policy on live traffic before enforcing it.
    pub shadow: Vec<String>,
    /// Paths whose `tools/list` answers hold only the tools the caller
    /// may call (each covers itself and everything under it; ADR 0022).
    pub filter_lists: Vec<String>,
}

impl Policy {
    /// No rules, deny by default, the D6 baseline on.
    #[must_use]
    pub fn deny_by_default() -> Self {
        Self {
            rules: Vec::new(),
            default: Effect::Forbid,
            high_impact: Vec::new(),
            user_tools: Vec::new(),
            baseline: true,
            shadow: Vec::new(),
            filter_lists: Vec::new(),
        }
    }

    fn is_high_impact(&self, call: &Call<'_>) -> bool {
        call.tool
            .is_some_and(|t| self.high_impact.iter().any(|p| glob(p, t)))
    }

    /// Why `call`, to a tool that acts for a user, has no user to act
    /// for, if it has none.
    fn without_a_user(&self, call: &Call<'_>) -> Option<String> {
        let for_a_user = call
            .tool
            .is_some_and(|t| self.user_tools.iter().any(|p| glob(p, t)));
        (for_a_user && call.subject_kind != Some(SubjectKind::User)).then(|| {
            let kind = call.subject_kind.map_or("no token", SubjectKind::name);
            format!("the tool acts for a user and the call's subject is {kind} (ADR 0021)")
        })
    }

    /// The D6 baseline: why `call` falls short of it, if it does.
    fn below_baseline(&self, call: &Call<'_>, high_impact: bool) -> Option<String> {
        if !self.baseline {
            return None;
        }
        if call.evidence < Evidence::Network && call.agent.is_none() {
            return Some(
                "the call has neither a valid token nor a provider-range match (D6)".into(),
            );
        }
        (high_impact && call.evidence < Evidence::Cryptographic).then(|| {
            format!(
                "the tool is high impact and needs cryptographic evidence; the call has {} (D6)",
                call.evidence.name()
            )
        })
    }
}

impl PolicyEngine for Policy {
    fn decide(&self, call: &Call<'_>) -> Decision {
        let high_impact = self.is_high_impact(call);
        if let Some(why) =
            (self.without_a_user(call)).or_else(|| self.below_baseline(call, high_impact))
        {
            return Decision::Deny(why);
        }
        let matching = |effect| {
            self.rules
                .iter()
                .position(|r| r.effect == effect && r.matches(call))
        };
        if let Some(i) = matching(Effect::Forbid) {
            return Decision::Deny(format!("forbidden by rule {}", i + 1));
        }
        if matching(Effect::Permit).is_some() || self.default == Effect::Permit {
            return Decision::Allow { high_impact };
        }
        Decision::Deny("no rule permits the call".into())
    }

    fn shadowed(&self, call: &Call<'_>) -> bool {
        self.shadow.iter().any(|p| covers(p, call.path))
    }

    fn high_impact(&self, call: &Call<'_>) -> bool {
        self.is_high_impact(call)
    }

    fn filters_lists(&self, call: &Call<'_>) -> bool {
        self.filter_lists.iter().any(|p| covers(p, call.path))
    }
}

#[cfg(test)]
mod tests;
