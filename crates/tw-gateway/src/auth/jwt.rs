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
mod tests {
    use super::*;

    fn enc(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().fold(0_u32, |acc, &b| acc << 8 | u32::from(b))
                << (8 * (3 - chunk.len()));
            for i in 0..=chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            }
        }
        out
    }

    fn token(header: &str, claims: &str) -> String {
        format!(
            "{}.{}.{}",
            enc(header.as_bytes()),
            enc(claims.as_bytes()),
            enc(b"sig")
        )
    }

    const CLAIMS: &str =
        r#"{"iss":"https://as","aud":["x","https://gw"],"exp":9,"scope":"a  b","azp":"c"}"#;

    fn claims(json: &str) -> Result<Claims, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn scopes_and_client_follow_each_issuers_claims() -> Result<(), serde_json::Error> {
        let base = r#""iss":"https://as","aud":"https://gw","exp":9"#;
        // Keycloak and RFC 9068: scope, client_id or azp.
        let keycloak = claims(&format!(r#"{{{base},"scope":"openid mcp","azp":"agent"}}"#))?;
        assert_eq!(keycloak.scopes(), ["openid", "mcp"]);
        assert_eq!(keycloak.client().as_deref(), Some("agent"));
        // Okta: scp as an array, cid.
        let okta = claims(&format!(r#"{{{base},"scp":["mcp","read"],"cid":"0oa1"}}"#))?;
        assert_eq!(okta.scopes(), ["mcp", "read"]);
        assert_eq!(okta.client().as_deref(), Some("0oa1"));
        // Entra ID v2: scp as a string, azp; v1: appid.
        let entra = claims(&format!(
            r#"{{{base},"scp":"mcp.read mcp.write","azp":"app"}}"#
        ))?;
        assert_eq!(entra.scopes(), ["mcp.read", "mcp.write"]);
        assert_eq!(entra.client().as_deref(), Some("app"));
        let v1 = claims(&format!(r#"{{{base},"appid":"app1"}}"#))?;
        assert_eq!(v1.client().as_deref(), Some("app1"));
        // scope wins over scp, and client_id over the rest.
        let both = claims(&format!(
            r#"{{{base},"scope":"a","scp":["b"],"client_id":"x","azp":"y","cid":"z"}}"#
        ))?;
        assert_eq!(both.scopes(), ["a"]);
        assert_eq!(both.client().as_deref(), Some("x"));
        // Approvers' role mapping still sees them.
        assert!(okta.other.contains_key("scp") && okta.other.contains_key("cid"));
        Ok(())
    }

    #[test]
    fn delegation_chains_are_read_current_actor_first() -> Result<(), serde_json::Error> {
        let base = r#""iss":"https://as","aud":"https://gw","exp":9,"sub":"alice""#;
        let direct = claims(&format!("{{{base}}}"))?;
        assert_eq!(direct.actors(4), Ok(Vec::new()));
        let chain = claims(&format!(
            r#"{{{base},"act":{{"sub":"agent","act":{{"client_id":"planner"}}}}}}"#
        ))?;
        assert_eq!(chain.actors(4), Ok(vec!["agent".into(), "planner".into()]));
        assert_eq!(chain.actors(2).map(|a| a.len()), Ok(2), "at the limit");
        assert!(chain.actors(1).is_err(), "over the limit");
        assert!(chain.actors(0).is_err(), "no delegation allowed");
        let nameless = claims(&format!(r#"{{{base},"act":{{"iss":"x"}}}}"#))?;
        assert!(nameless.actors(4).is_err());
        Ok(())
    }

    #[test]
    fn a_subject_is_a_user_unless_the_token_says_otherwise() -> Result<(), serde_json::Error> {
        use tunnelward_policy::SubjectKind::{Client, User};
        let base = r#""iss":"https://as","aud":"https://gw","exp":9,"client_id":"bot""#;
        let cases = [
            (r#","sub":"alice""#, User),
            ("", Client),
            (r#","sub":"bot""#, Client),
            (r#","sub":"oid-1","idtyp":"app""#, Client),
            (r#","sub":"bot@clients","gty":"client-credentials""#, Client),
            (
                r#","sub":"uuid","preferred_username":"service-account-bot""#,
                Client,
            ),
            (r#","sub":"uuid","preferred_username":"alice""#, User),
        ];
        for (extra, kind) in cases {
            assert_eq!(
                claims(&format!("{{{base}{extra}}}"))?.subject_kind(None),
                kind,
                "{extra}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_well_formed_token_parses() {
        let t = parse(&token(
            r#"{"alg":"ES256","kid":"k","typ":"at+jwt"}"#,
            CLAIMS,
        ));
        let t = t.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((t.alg, t.kid.as_deref()), (Alg::Es256, Some("k")));
        assert!(t.claims.for_audience("https://gw") && !t.claims.for_audience("https://other"));
        assert_eq!(t.claims.scopes(), ["a", "b"]);
        assert_eq!(t.signature, b"sig");
    }

    #[test]
    fn malformed_and_unsafe_tokens_are_refused() {
        let cases = [
            (token(r#"{"alg":"none"}"#, CLAIMS), "algorithm"),
            (token(r#"{"alg":"HS256"}"#, CLAIMS), "algorithm"),
            (
                token(r#"{"alg":"ES256","crit":["b64"]}"#, CLAIMS),
                "critical",
            ),
            (
                token(r#"{"alg":"ES256","typ":"dpop+jwt"}"#, CLAIMS),
                "access token",
            ),
            (token(r#"{"alg":"ES256"}"#, r#"{"iss":"x"}"#), "claims"),
            ("a.b".to_owned(), "not a signed JWT"),
            ("a.b.c.d".to_owned(), "not a signed JWT"),
            ("x".repeat(MAX_TOKEN + 1), "too long"),
        ];
        for (t, why) in cases {
            let err = parse(&t).err().unwrap_or("parsed");
            assert!(err.contains(why), "{why}: got {err}");
        }
    }
}
