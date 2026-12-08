// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `[[providers.signers]]`: the agents whose Web Bot Auth signatures a
//! gateway verifies (FR-12).
//!
//! ```toml
//! [providers]
//! on_invalid = "downgrade"       # or "reject": 401 TW-I010
//! ca = "/etc/ssl/cert.pem"       # optional roots for the directories
//!
//! [[providers.routes]]           # optional: a route's own on_invalid
//! route = "mcp/payments"         # the route claim, exactly
//! on_invalid = "reject"
//!
//! [[providers.signers]]
//! signature_agent = "https://chatgpt.com"   # exactly as in Signature-Agent
//! provider = "openai"
//! agent = "chatgpt-agent"
//! # directory = "https://chatgpt.com/.well-known/http-message-signatures-directory"
//! ```
//!
//! Only listed agents are verified, and each directory is fetched from
//! the URL configured here, never one a request names.

use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use tunnelward_gateway::{BotAuth, KeySet, OnInvalid, Signer};

/// Where a key directory lives, under the agent's origin.
const DIRECTORY: &str = "/.well-known/http-message-signatures-directory";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignerPart {
    signature_agent: String,
    provider: String,
    agent: String,
    directory: Option<String>,
}

/// `[[providers.routes]]`: one route's own answer to a failing signature.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoutePart {
    route: String,
    on_invalid: String,
}

/// The routes' own rules, each route once.
fn route_rules(parts: &[RoutePart], problems: &mut Vec<String>) -> Vec<(String, OnInvalid)> {
    let mut rules: Vec<(String, OnInvalid)> = Vec::new();
    for part in parts {
        let rule = policy(Some(&part.on_invalid))
            .map_err(|e| problems.push(format!("[[providers.routes]] {:?}: {e}", part.route)))
            .ok();
        if rules.iter().any(|(r, _)| *r == part.route) {
            problems.push(format!(
                "[[providers.routes]] {:?} is listed twice",
                part.route
            ));
        } else if let Some(rule) = rule {
            rules.push((part.route.clone(), rule));
        }
    }
    rules
}

/// The verifier for `parts`, and the key sets to keep fresh.
pub(crate) fn check(
    parts: &[SignerPart],
    on_invalid: Option<&str>,
    routes: &[RoutePart],
    ca: Option<PathBuf>,
    problems: &mut Vec<String>,
) -> Option<(Arc<BotAuth>, Vec<Arc<KeySet>>)> {
    let on_invalid = policy(on_invalid)
        .map_err(|e| problems.push(format!("[providers] {e}")))
        .ok();
    let rules = route_rules(routes, problems);
    let roots = crate::agents::system_roots(ca)
        .map_err(|e| problems.push(format!("[providers] ca: {e}")))
        .ok();
    // Each signer is checked even without roots (Windows has no CA
    // bundle file), so every problem is listed at once.
    let checking = roots
        .clone()
        .unwrap_or_else(|| Arc::new(tunnelward_crypto::rustls::RootCertStore::empty()));
    let signers: Vec<Signer> = parts
        .iter()
        .filter_map(|p| signer(p, &checking).map_err(|e| problems.push(e)).ok())
        .collect();
    roots?;
    let keys = signers.iter().map(|s| s.keys.clone()).collect();
    let mut bot_auth = BotAuth::new(signers, on_invalid?);
    bot_auth.routes = rules;
    Some((Arc::new(bot_auth), keys))
}

/// An `on_invalid` value, `reject` when absent.
fn policy(on_invalid: Option<&str>) -> Result<OnInvalid, String> {
    match on_invalid.unwrap_or("reject") {
        "reject" => Ok(OnInvalid::Reject),
        "downgrade" => Ok(OnInvalid::Downgrade),
        other => Err(format!("on_invalid {other:?}: give reject or downgrade")),
    }
}

fn signer(
    part: &SignerPart,
    roots: &Arc<tunnelward_crypto::rustls::RootCertStore>,
) -> Result<Signer, String> {
    let at = format!(
        "[[providers.signers]] signature_agent {:?}",
        part.signature_agent
    );
    if !part.signature_agent.starts_with("https://") {
        return Err(format!("{at}: give the agent's https:// URL"));
    }
    let directory = part
        .directory
        .clone()
        .unwrap_or_else(|| format!("{}{DIRECTORY}", part.signature_agent.trim_end_matches('/')));
    let keys = KeySet::from_url(&directory, roots.clone()).map_err(|e| format!("{at}: {e}"))?;
    Ok(Signer {
        signature_agent: part.signature_agent.clone(),
        provider: part.provider.clone(),
        agent: part.agent.clone(),
        keys: Arc::new(keys),
    })
}
