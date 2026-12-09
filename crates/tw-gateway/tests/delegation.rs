// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Delegated identity (WP-TT33, ADR 0021): a tool that acts for a user
//! refuses a client acting for itself; a token's `act` chain reaches the
//! policy and the audit log, and a chain over the limit is refused.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, StatusCode};
use tunnelward_connector::register;
use tunnelward_gateway::{AgentAuth, ClientClaim, Issuer, KeySet};
use tunnelward_policy::{Effect, Policy, Rule};

use common::ingress::{h1, ingress_config, start_ingress};
use common::jwt::{Signer, now};
use common::{Res, audit_sink, connector_config, echo, logged, registration};

const ISSUER: &str = "https://as.example.org";
const RESOURCE: &str = "https://mcp.example.org";

/// Everything permitted except: `send_email` acts for a user, and calls
/// that `intern-bot` makes for someone are forbidden.
fn policy() -> Policy {
    Policy {
        rules: vec![Rule {
            actors: vec!["intern-bot".into()],
            ..Rule::any(Effect::Forbid)
        }],
        default: Effect::Permit,
        user_tools: vec!["send_email".into()],
        ..Policy::deny_by_default()
    }
}

/// A gateway trusting `key`, allowing `max_delegation` actors, with
/// [`policy`] and an audit log named `name` (one per test: tests run at
/// once), and a connector on `mcp`.
async fn gateway(
    name: &str,
    key: &Signer,
    max_delegation: usize,
) -> Res<(String, Arc<tunnelward_audit::Sink>, std::path::PathBuf)> {
    gateway_marking(name, key, max_delegation, None).await
}

/// [`gateway`], its issuer marking clients with `client_claim`.
async fn gateway_marking(
    name: &str,
    key: &Signer,
    max_delegation: usize,
    client_claim: Option<ClientClaim>,
) -> Res<(String, Arc<tunnelward_audit::Sink>, std::path::PathBuf)> {
    let keys = KeySet::from_jwks(Signer::jwks(&[key]).as_bytes())?;
    let issuer = Issuer {
        issuer: ISSUER.into(),
        keys: Arc::new(keys),
        client_claim,
    };
    let mut auth = AgentAuth::new(RESOURCE, vec![issuer]);
    auth.max_delegation = max_delegation;
    let (sink, path) = audit_sink(name)?;
    let mut config = ingress_config(|i| {
        i.agent_auth = Some(auth);
        i.policy = Some(Arc::new(policy()));
    })?;
    config.audit = Some(sink.clone());
    let (_gateway, connectors, ingress) = start_ingress(config).await?;
    let session = register(&connector_config(
        &connectors,
        registration(1, &["mcp"], &[]),
    )?)
    .await?;
    tokio::spawn(async move {
        let service = hyper::service::service_fn(|req| {
            std::future::ready(Ok::<_, std::convert::Infallible>(echo("mcp", &req)))
        });
        let _ended = session.serve(service).await;
    });
    Ok((ingress, sink, path))
}

/// A token for client `bot` with the claims in `extra` (each `,"k":v`).
fn token(key: &Signer, extra: &str) -> Res<String> {
    key.token(&format!(
        r#"{{"iss":"{ISSUER}","aud":"{RESOURCE}","client_id":"bot","exp":{}{extra}}}"#,
        now() + 3600
    ))
}

/// Calls `tool` with `token`: the HTTP status, and the JSON-RPC error's
/// message, if the answer is one.
async fn call(ingress: &str, token: &str, tool: &str) -> Res<(StatusCode, Option<String>)> {
    let body =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}"}}}}"#);
    let request = Request::post("/mcp")
        .header("host", "mcp.example.org")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Full::new(Bytes::from(body)))?;
    let (status, _, text) = h1(ingress, request).await?;
    let error = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_owned));
    Ok((status, error))
}

#[tokio::test]
async fn a_client_acting_for_itself_cannot_call_a_tool_for_a_user() -> Res<()> {
    let key = Signer::es256("k1")?;
    let (ingress, _sink, _) = gateway("delegation-user", &key, 4).await?;
    let app = token(&key, r#","sub":"bot""#)?;
    let (status, error) = call(&ingress, &app, "send_email").await?;
    assert_eq!(status, StatusCode::OK, "a JSON-RPC answer");
    let error = error.ok_or("the call reached the server")?;
    assert!(error.contains("subject is client"), "{error}");
    assert_eq!(
        call(&ingress, &app, "read_inbox").await?,
        (StatusCode::OK, None),
        "other tools are not affected"
    );
    let user = token(&key, r#","sub":"alice""#)?;
    assert_eq!(
        call(&ingress, &user, "send_email").await?,
        (StatusCode::OK, None)
    );
    Ok(())
}

#[tokio::test]
async fn the_act_chain_reaches_the_policy_and_the_audit_log() -> Res<()> {
    let key = Signer::es256("k1")?;
    let (ingress, sink, path) = gateway("delegation-act", &key, 4).await?;
    let delegated = token(
        &key,
        r#","sub":"alice","act":{"sub":"mail-agent","act":{"sub":"planner"}}"#,
    )?;
    assert_eq!(
        call(&ingress, &delegated, "send_email").await?,
        (StatusCode::OK, None),
        "an agent acting for alice may send her email"
    );
    let intern = token(&key, r#","sub":"alice","act":{"sub":"intern-bot"}"#)?;
    let (_, error) = call(&ingress, &intern, "read_inbox").await?;
    assert!(
        error.is_some_and(|e| e.contains("forbidden by rule 1")),
        "a rule naming the actor applies"
    );
    let entries = logged(&sink, &path, "request")?;
    let first = entries.first().ok_or("no request entry")?;
    assert_eq!(first["subject_kind"], "user");
    let subject = first["subject"].as_str().ok_or("no subject")?;
    assert_ne!(subject, "alice", "the subject is a pseudonym");
    let actors = first["actors"].as_array().ok_or("no actors")?;
    assert_eq!(actors.len(), 2, "current actor first, then the one before");
    assert!(actors.iter().all(|a| a != "mail-agent" && a != "planner"));
    assert_ne!(actors[0], actors[1]);
    Ok(())
}

#[tokio::test]
async fn a_chain_over_the_limit_is_refused() -> Res<()> {
    let key = Signer::es256("k1")?;
    let (ingress, _sink, _) = gateway("delegation-deep", &key, 1).await?;
    let deep = token(
        &key,
        r#","sub":"alice","act":{"sub":"a","act":{"sub":"b"}}"#,
    )?;
    let (status, _) = call(&ingress, &deep, "read_inbox").await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "TW-I008");
    let one = token(&key, r#","sub":"alice","act":{"sub":"a"}"#)?;
    assert_eq!(call(&ingress, &one, "read_inbox").await?.0, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn an_issuers_own_client_marker_is_read() -> Res<()> {
    let key = Signer::es256("k1")?;
    let claim = ClientClaim {
        name: "token_use".into(),
        value: "client".into(),
    };
    let (ingress, _sink, _) = gateway_marking("delegation-marker", &key, 4, Some(claim)).await?;
    let marked = token(&key, r#","sub":"svc-42","token_use":"client""#)?;
    let (status, error) = call(&ingress, &marked, "send_email").await?;
    assert_eq!(status, StatusCode::OK, "a JSON-RPC answer");
    let error = error.ok_or("a client marked by the issuer's claim sent email")?;
    assert!(error.contains("subject is client"), "{error}");
    let listed = token(&key, r#","sub":"svc-43","token_use":["access","client"]"#)?;
    assert!(
        call(&ingress, &listed, "send_email").await?.1.is_some(),
        "an array holding it"
    );
    let user = token(&key, r#","sub":"alice","token_use":"access""#)?;
    assert_eq!(
        call(&ingress, &user, "send_email").await?,
        (StatusCode::OK, None),
        "another value: a user"
    );
    Ok(())
}
