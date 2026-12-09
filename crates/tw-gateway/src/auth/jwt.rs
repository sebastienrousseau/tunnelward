// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! JWT access tokens (RFC 7519, RFC 9068): the compact form split and
//! decoded, and the claims a resource server checks.

use serde::Deserialize;

use super::b64;
use super::jwk::Alg;

/// Longest token read, in bytes.
pub(crate) const MAX_TOKEN: usize = 8 * 1024;

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
    /// Critical extensions: none are understood, so any makes the token
    /// unusable (RFC 7515 section 4.1.11).
    crit: Option<serde_json::Value>,
}

/// `aud`: one audience or several.
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// A claim and the value that marks a token's subject as a client
/// acting for itself (client credentials): `value` itself, or an array
/// holding it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientClaim {
    /// The claim's name, such as `token_use`.
    pub name: String,
    /// The value that marks a client, such as `client`.
    pub value: String,
}

/// The claims checked or recorded.
#[derive(Deserialize)]
pub(crate) struct Claims {
    pub(crate) iss: String,
    /// The subject: who the token names.
    pub(crate) sub: Option<String>,
    aud: Audience,
    pub(crate) exp: u64,
    pub(crate) nbf: Option<u64>,
    pub(crate) client_id: Option<String>,
    pub(crate) azp: Option<String>,
    pub(crate) scope: Option<String>,
    /// For single-use tokens (FR-13).
    pub(crate) jti: Option<String>,
    /// What the token is bound to (RFC 7800): a `DPoP` key or a client
    /// certificate.
    pub(crate) cnf: Option<Confirmation>,
    /// Who acts for the subject (RFC 8693 section 4.1): the current
    /// actor, each earlier one nested inside.
    pub(crate) act: Option<Actor>,
    /// Every other claim, for an API that maps one to a role.
    #[serde(flatten)]
    pub(crate) other: serde_json::Map<String, serde_json::Value>,
}

/// `act`: one actor in a delegation chain.
#[derive(Deserialize)]
pub(crate) struct Actor {
    sub: Option<String>,
    client_id: Option<String>,
    /// The actor before this one.
    act: Option<Box<Actor>>,
}

/// `cnf`: the key or certificate a token is bound to.
#[derive(Deserialize)]
pub(crate) struct Confirmation {
    /// RFC 9449: the SHA-256 thumbprint of the `DPoP` key.
    pub(crate) jkt: Option<String>,
    /// RFC 8705: the SHA-256 of the client certificate.
    #[serde(rename = "x5t#S256")]
    pub(crate) x5t_s256: Option<String>,
}

impl Claims {
    /// Whether `resource` is among the audiences.
    pub(crate) fn for_audience(&self, resource: &str) -> bool {
        match &self.aud {
            Audience::One(a) => a == resource,
            Audience::Many(all) => all.iter().any(|a| a == resource),
        }
    }

    /// The client the token was issued to: `client_id` (RFC 9068), else
    /// `azp` (OIDC: Keycloak, Entra ID v2), `cid` (Okta) or
    /// `appid` (Entra ID v1).
    pub(crate) fn client(&self) -> Option<String> {
        let named = |claim| {
            self.other
                .get(claim)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        };
        (self.client_id.clone().or_else(|| self.azp.clone()))
            .or_else(|| named("cid"))
            .or_else(|| named("appid"))
    }

    /// The actors of a delegated token, the current one first: each one's
    /// `sub`, else its `client_id`. Empty for a token that is not
    /// delegated.
    ///
    /// # Errors
    ///
    /// An actor that names no one, or a chain longer than `max`.
    pub(crate) fn actors(&self, max: usize) -> Result<Vec<String>, &'static str> {
        let mut actors = Vec::new();
        let mut next = self.act.as_ref();
        while let Some(actor) = next {
            if actors.len() == max {
                return Err("the token's delegation chain is too long");
            }
            let name = (actor.sub.clone())
                .or_else(|| actor.client_id.clone())
                .ok_or("an actor in the token's act claim names no one")?;
            actors.push(name);
            next = actor.act.as_deref();
        }
        Ok(actors)
    }

    /// Whom `sub` names: a client acting for itself when there is no
    /// `sub`, when it is the client's own id (RFC 9068 section 2.2), or
    /// when the issuer says so (Entra ID `idtyp` `app`, Auth0 `gty`
    /// `client-credentials`, Keycloak's `service-account-` users), or
    /// when it carries `marker`, its issuer's own; a user otherwise.
    pub(crate) fn subject_kind(
        &self,
        marker: Option<&ClientClaim>,
    ) -> tunnelward_policy::SubjectKind {
        use tunnelward_policy::SubjectKind;
        let client = self.sub.is_none()
            || self.sub == self.client()
            || marker.is_some_and(|m| self.carries(m))
            || self.an_issuers_client();
        if client {
            SubjectKind::Client
        } else {
            SubjectKind::User
        }
    }

    /// Whether a known issuer's own claim marks a client: Entra ID's
    /// `idtyp` `app`, Auth0's `gty` `client-credentials`, Keycloak's
    /// `service-account-` users.
    fn an_issuers_client(&self) -> bool {
        let text = |claim| self.other.get(claim).and_then(|v| v.as_str());
        text("idtyp") == Some("app")
            || text("gty") == Some("client-credentials")
            || text("preferred_username").is_some_and(|u| u.starts_with("service-account-"))
    }

    /// Whether the token's `marker.name` claim is `marker.value`, or an
    /// array holding it.
    fn carries(&self, marker: &ClientClaim) -> bool {
        match self.other.get(&marker.name) {
            Some(serde_json::Value::String(s)) => *s == marker.value,
            Some(serde_json::Value::Array(all)) => all.iter().any(|v| *v == *marker.value),
            _ => false,
        }
    }

    /// The scopes granted: the space-separated `scope` (RFC 9068); in a
    /// token without one, `scp`, space-separated (Entra ID) or an array
    /// (Okta).
    pub(crate) fn scopes(&self) -> Vec<&str> {
        if let Some(scope) = self.scope.as_deref() {
            return words(scope);
        }
        match self.other.get("scp") {
            Some(serde_json::Value::String(s)) => words(s),
            Some(serde_json::Value::Array(all)) => all.iter().filter_map(|v| v.as_str()).collect(),
            _ => Vec::new(),
        }
    }
}

/// The words of a space-separated list.
fn words(list: &str) -> Vec<&str> {
    list.split(' ').filter(|s| !s.is_empty()).collect()
}

/// A token split and decoded, its signature not yet checked.
pub(crate) struct Token {
    pub(crate) alg: Alg,
    pub(crate) alg_name: String,
    pub(crate) kid: Option<String>,
    pub(crate) claims: Claims,
    /// `header.payload`, the bytes the signature covers.
    pub(crate) signed: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

/// `token` split, decoded and checked for shape: three parts, an accepted
/// algorithm, no critical extensions, an access-token `typ` if any.
pub(crate) fn parse(token: &str) -> Result<Token, &'static str> {
    if token.len() > MAX_TOKEN {
        return Err("the token is too long");
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the token is not a signed JWT");
    };
    let header: Header = json(h).ok_or("the token header does not parse")?;
    let alg = Alg::named(&header.alg).ok_or("the token's algorithm is not accepted")?;
    if header.crit.is_some() {
        return Err("the token has critical extensions");
    }
    if header
        .typ
        .as_deref()
        .is_some_and(|t| !is_access_token_type(t))
    {
        return Err("the token is not an access token");
    }
    let claims: Claims = json(p).ok_or("the token claims do not parse")?;
    let signature = b64::decode(s).ok_or("the token signature does not decode")?;
    Ok(Token {
        alg,
        alg_name: header.alg,
        kid: header.kid,
        claims,
        signed: token.as_bytes()[..h.len() + 1 + p.len()].to_vec(),
        signature,
    })
}

/// `JWT` and RFC 9068's `at+jwt`, case-insensitively, with or without
/// the `application/` prefix.
fn is_access_token_type(typ: &str) -> bool {
    let t = typ.to_ascii_lowercase();
    let t = t.strip_prefix("application/").unwrap_or(&t);
    t == "jwt" || t == "at+jwt"
}

fn json<T: for<'de> Deserialize<'de>>(part: &str) -> Option<T> {
    serde_json::from_slice(&b64::decode(part)?).ok()
}

#[cfg(test)]
#[path = "jwt_tests.rs"]
mod tests;
