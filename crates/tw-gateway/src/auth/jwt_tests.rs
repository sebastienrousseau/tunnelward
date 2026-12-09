// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn enc(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n =
            chunk.iter().fold(0_u32, |acc, &b| acc << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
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
