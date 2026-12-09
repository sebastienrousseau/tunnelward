// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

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
    let resource = optional("TW_OIDC_RESOURCE").unwrap_or_else(|| "https://mcp.example.org".into());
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
    let checked = check(Path::new("."), &agents, &mut problems).ok_or(format!("{problems:?}"))?;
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
