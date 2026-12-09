// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The gateway file's `[agents]` section: the bearer tokens agents must
//! present (MCP authorisation).
//!
//! ```toml
//! [agents]
//! resource = "https://mcp.example.org"  # the URL agents use; tokens' aud
//! scopes = ["mcp"]                      # optional: required on every token
//! ca = "/etc/ssl/cert.pem"              # optional roots for jwks_uri; default
//!                                       # SSL_CERT_FILE, then the system bundle
//! refresh_secs = 600                    # how often to fetch jwks_uri again
//!
//! dpop_window_secs = 60                 # how far a DPoP proof's iat may be off
//! max_delegation = 4                    # most actors in a token's act chain
//!                                       # (RFC 8693); 0 refuses delegated tokens
//!
//! [[agents.issuers]]
//! issuer = "https://auth.example.org"   # exactly as in the tokens' iss
//! jwks_uri = "https://auth.example.org/.well-known/jwks.json"   # or jwks = "keys.json"
//! client_claim = { name = "token_use", value = "client" }  # optional: the claim
//!                                       # marking its client-credentials tokens,
//!                                       # beside the conventions it knows (ADR 0021)
//!
//! [[agents.paths]]                      # optional (FR-13): what a path demands
//! path = "/mcp/payments"                # this path and everything under it
//! sender_constrained = true             # tokens bound to a DPoP key or a
//!                                       # client certificate only
//! single_use = true                     # each token's jti once
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tunnelward_crypto::rustls::RootCertStore;
use tunnelward_gateway::{AgentAuth, ClientClaim, Issuer, KeySet, TokenRule};

use crate::config::{Problems, resolve, roots};

/// Where the system's CA bundle usually is, in the order tried.
const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/cert.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Agents {
    resource: String,
    #[serde(default)]
    scopes: Vec<String>,
    ca: Option<PathBuf>,
    refresh_secs: Option<u64>,
    dpop_window_secs: Option<u64>,
    max_delegation: Option<usize>,
    #[serde(default)]
    issuers: Vec<IssuerPart>,
    #[serde(default)]
    paths: Vec<PathPart>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathPart {
    path: String,
    #[serde(default)]
    sender_constrained: bool,
    #[serde(default)]
    single_use: bool,
}

/// The `[[<name>.paths]]` rules, each path given once and starting `/`.
fn token_rules(parts: &[PathPart], name: &str, problems: &mut Problems) -> Vec<TokenRule> {
    let mut seen = std::collections::HashSet::new();
    for part in parts {
        let at = format!("[[{name}.paths]] path {:?}", part.path);
        if !part.path.starts_with('/') {
            problems.push(format!("{at}: start it with /"));
        }
        if !seen.insert(part.path.trim_end_matches('/')) {
            problems.push(format!("{at} is listed twice"));
        }
        if !part.sender_constrained && !part.single_use {
            problems.push(format!(
                "{at}: demands nothing; set sender_constrained or single_use"
            ));
        }
    }
    parts
        .iter()
        .map(|p| TokenRule {
            path: p.path.clone(),
            sender_constrained: p.sender_constrained,
            single_use: p.single_use,
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerPart {
    issuer: String,
    jwks_uri: Option<String>,
    jwks: Option<PathBuf>,
    client_claim: Option<MarkerPart>,
}

/// `client_claim = { name, value }`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkerPart {
    name: String,
    value: String,
}

/// The issuer's client marker, or why it is not one.
fn marker(part: &IssuerPart) -> Result<Option<ClientClaim>, String> {
    let Some(m) = &part.client_claim else {
        return Ok(None);
    };
    if m.name.is_empty() || m.value.is_empty() {
        return Err("client_claim: give a name and a value".to_owned());
    }
    Ok(Some(ClientClaim {
        name: m.name.clone(),
        value: m.value.clone(),
    }))
}

/// The checked section: the gateway's setting and the key sets that
/// need fetching, with how often.
pub(crate) struct Checked {
    pub(crate) auth: AgentAuth,
    pub(crate) fetched: Vec<Arc<KeySet>>,
    pub(crate) refresh: Duration,
}

/// Checks `agents`, read from a file in `base`, adding to `problems`.
pub(crate) fn check(base: &Path, agents: &Agents, problems: &mut Problems) -> Option<Checked> {
    check_named(base, agents, "agents", problems)
}

/// [`check`] for a section of the same shape named `name`, such as the
/// control file's `[operators]` (ADR 0012).
pub(crate) fn check_named(
    base: &Path,
    agents: &Agents,
    name: &str,
    problems: &mut Problems,
) -> Option<Checked> {
    let before = problems.len();
    if !agents.resource.starts_with("https://") && !agents.resource.starts_with("http://") {
        problems.push(format!(
            "[{name}] resource {:?}: give the https:// URL {name} use",
            agents.resource
        ));
    }
    if agents.issuers.is_empty() {
        problems.push(format!("[{name}]: name at least one [[{name}.issuers]]"));
    }
    let rules = token_rules(&agents.paths, name, problems);
    let mut fetched = Vec::new();
    let issuers: Vec<Issuer> = agents
        .issuers
        .iter()
        .filter_map(|part| issuer(base, agents, (name, part), &mut fetched, problems))
        .collect();
    (problems.len() == before).then(|| {
        let mut auth = AgentAuth::new(agents.resource.clone(), issuers);
        auth.scopes.clone_from(&agents.scopes);
        auth.token_rules = rules;
        if let Some(secs) = agents.dpop_window_secs {
            auth.dpop_window = Duration::from_secs(secs.clamp(5, 600));
        }
        auth.max_delegation = agents.max_delegation.unwrap_or(auth.max_delegation);
        Checked {
            auth,
            fetched,
            refresh: Duration::from_secs(agents.refresh_secs.unwrap_or(600).max(60)),
        }
    })
}

fn issuer(
    base: &Path,
    agents: &Agents,
    (name, part): (&str, &IssuerPart),
    fetched: &mut Vec<Arc<KeySet>>,
    problems: &mut Problems,
) -> Option<Issuer> {
    let at = format!("[[{name}.issuers]] issuer {:?}", part.issuer);
    let keys = match (&part.jwks_uri, &part.jwks) {
        (Some(_), Some(_)) => Err("give jwks_uri or jwks, not both".to_owned()),
        (None, None) => Err("give jwks_uri or jwks".to_owned()),
        (None, Some(file)) => fixed(&resolve(base, file)),
        (Some(url), None) => fetched_from(base, agents, url).inspect(|k| fetched.push(k.clone())),
    };
    match keys.and_then(|keys| Ok((keys, marker(part)?))) {
        Ok((keys, client_claim)) => Some(Issuer {
            issuer: part.issuer.clone(),
            keys,
            client_claim,
        }),
        Err(why) => {
            problems.push(format!("{at}: {why}"));
            None
        }
    }
}

/// The key set fetched from `url`. The URL is checked first: without a
/// CA bundle (Windows has none) the bundle's problem would hide the
/// URL's.
fn fetched_from(base: &Path, agents: &Agents, url: &str) -> Result<Arc<KeySet>, String> {
    KeySet::from_url(url, Arc::new(RootCertStore::empty())).map_err(|e| e.to_string())?;
    let roots = ca_roots(base, agents)?;
    KeySet::from_url(url, roots)
        .map(Arc::new)
        .map_err(|e| e.to_string())
}

/// One issuer's keys for a section other than `[agents]` (the approvers'
/// provider, ADR 0014): the file `jwks`, or fetched from `jwks_uri`
/// trusting `roots`, with whether they need refreshing.
pub(crate) fn issuer_keys(
    base: &Path,
    (jwks_uri, jwks): (Option<&str>, Option<&PathBuf>),
    roots: Arc<RootCertStore>,
) -> Result<(Arc<KeySet>, bool), String> {
    match (jwks_uri, jwks) {
        (Some(_), Some(_)) => Err("give jwks_uri or jwks, not both".to_owned()),
        (None, None) => Err("give jwks_uri or jwks".to_owned()),
        (None, Some(file)) => fixed(&resolve(base, file)).map(|k| (k, false)),
        (Some(url), None) => KeySet::from_url(url, roots)
            .map(|k| (Arc::new(k), true))
            .map_err(|e| e.to_string()),
    }
}

fn fixed(path: &Path) -> Result<Arc<KeySet>, String> {
    let json = std::fs::read(path).map_err(|e| format!("jwks {}: {e}", path.display()))?;
    KeySet::from_jwks(&json)
        .map(Arc::new)
        .map_err(|e| format!("jwks {}: {e}", path.display()))
}

/// The roots `jwks_uri` fetches trust: `ca`, else the system's.
fn ca_roots(
    base: &Path,
    agents: &Agents,
) -> Result<Arc<tunnelward_crypto::rustls::RootCertStore>, String> {
    system_roots(agents.ca.as_ref().map(|ca| resolve(base, ca)))
}

/// `explicit`, else `SSL_CERT_FILE`, else the first system CA bundle
/// found, as a root store for HTTPS fetches.
pub(crate) fn system_roots(
    explicit: Option<PathBuf>,
) -> Result<Arc<tunnelward_crypto::rustls::RootCertStore>, String> {
    let path = match (explicit, std::env::var_os("SSL_CERT_FILE")) {
        (Some(path), _) => path,
        (None, Some(env)) => PathBuf::from(env),
        (None, None) => SYSTEM_BUNDLES
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .ok_or("no CA bundle found; set [agents] ca or SSL_CERT_FILE")?,
    };
    roots(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Res = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    fn var(name: &str) -> Result<String, String> {
        std::env::var(name).map_err(|_| format!("set {name}"))
    }

    fn bearer(token: &str) -> Result<hyper::HeaderMap, hyper::header::InvalidHeaderValue> {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            hyper::header::AUTHORIZATION,
            format!("Bearer {token}").parse()?,
        );
        Ok(headers)
    }

    /// The `[agents]` section the `TW_OIDC_*` variables describe.
    fn live_section() -> Result<String, String> {
        let optional = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
        let resource =
            optional("TW_OIDC_RESOURCE").unwrap_or_else(|| "https://mcp.example.org".into());
        let mut lines = vec![format!("resource = {resource:?}")];
        lines.extend(optional("TW_OIDC_SCOPE").map(|scope| format!("scopes = [{scope:?}]")));
        lines.extend(optional("TW_OIDC_CA").map(|ca| format!("ca = {ca:?}")));
        let (issuer, jwks) = (var("TW_OIDC_ISSUER")?, var("TW_OIDC_JWKS")?);
        lines.push(format!(
            "[[issuers]]\nissuer = {issuer:?}\njwks_uri = {jwks:?}"
        ));
        Ok(lines.join("\n"))
    }

    /// `[agents]` for the live issuer the `TW_OIDC_*` variables name, as
    /// a gateway loads it, its key sets fetched. `TW_OIDC_SCOPE` and
    /// `TW_OIDC_CA` may be unset: no scope required, the system's roots.
    async fn live_agents() -> Result<Checked, Box<dyn std::error::Error + Send + Sync>> {
        let agents: Agents = toml::from_str(&live_section()?)?;
        let mut problems = Problems::default();
        let checked =
            check(Path::new("."), &agents, &mut problems).ok_or(format!("{problems:?}"))?;
        for keys in &checked.fetched {
            assert!(keys.refresh().await? > 0, "the issuer's key set is empty");
        }
        Ok(checked)
    }

    /// A live issuer's published key set (`TW_OIDC_ISSUER`,
    /// `TW_OIDC_JWKS`) is fetched over HTTPS and holds keys the gateway
    /// can use, with no token: for Entra ID's and Okta's public key sets.
    #[tokio::test]
    #[ignore = "needs network access to a live issuer's key set: TW_OIDC_JWKS"]
    async fn a_live_issuers_key_set_is_read() -> Res {
        live_agents().await.map(|_| ())
    }

    /// A live authorisation server's tokens through the `[agents]` section
    /// as a gateway loads it: a token for this resource accepted and its
    /// client named (`TW_OIDC_TOKEN`, `TW_OIDC_CLIENT`), and, when
    /// `TW_OIDC_TOKEN_UNSCOPED` is set, a token issued without the
    /// required scope refused (with Keycloak set up as the manual says, it
    /// also lacks the audience). `scripts/identity-e2e.sh keycloak` sets
    /// the variables; `scripts/oidc-live.sh` takes them for an Entra ID
    /// tenant or an Okta org.
    #[tokio::test]
    #[ignore = "needs an authorisation server: scripts/identity-e2e.sh keycloak"]
    async fn a_live_issuers_tokens_are_checked() -> Res {
        let checked = live_agents().await?;
        let now = std::time::SystemTime::now();
        let caller = checked.auth.bearer(&bearer(&var("TW_OIDC_TOKEN")?)?, now)?;
        assert_eq!(caller.client_id, Some(var("TW_OIDC_CLIENT")?));
        assert_eq!(
            caller.subject_kind,
            tunnelward_policy::SubjectKind::Client,
            "a client-credentials token names the client, not a user (ADR 0021)"
        );
        if let Ok(unscoped) = std::env::var("TW_OIDC_TOKEN_UNSCOPED") {
            let refused = checked.auth.bearer(&bearer(&unscoped)?, now);
            assert!(refused.is_err(), "a token without the scope");
        }
        Ok(())
    }
}
