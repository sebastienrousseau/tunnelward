// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Rate limits per OAuth client (G13, WP-TT33): a client over its budget
//! gets 429 TW-I014 whatever address it calls from, and other clients
//! keep theirs.

mod common;

use std::sync::Arc;

use hyper::StatusCode;
use tunnelward_connector::register;
use tunnelward_gateway::{AgentAuth, Issuer, KeySet, RateLimit};

use common::ingress::{get, h1, ingress_config, start_ingress};
use common::jwt::{Signer, now};
use common::{Res, connector_config, echo, registration};

const ISSUER: &str = "https://as.example.org";
const RESOURCE: &str = "https://mcp.example.org";

/// A gateway trusting `key`, with `per_client` set, and a connector on
/// `mcp` that echoes.
async fn gateway(key: &Signer, per_client: Option<RateLimit>) -> Res<String> {
    let keys = KeySet::from_jwks(Signer::jwks(&[key]).as_bytes())?;
    let issuer = Issuer {
        issuer: ISSUER.into(),
        keys: Arc::new(keys),
        client_claim: None,
    };
    let config = ingress_config(|i| {
        i.agent_auth = Some(AgentAuth::new(RESOURCE, vec![issuer]));
        i.client_rate_limit = per_client;
    })?;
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
    Ok(ingress)
}

/// A token naming `client` (or, without one, only `sub`).
fn token(key: &Signer, client: Option<&str>, sub: &str) -> Res<String> {
    let t = now();
    let client = client.map_or(String::new(), |c| format!(r#","client_id":"{c}""#));
    key.token(&format!(
        r#"{{"iss":"{ISSUER}","aud":"{RESOURCE}","sub":"{sub}"{client},"exp":{}}}"#,
        t + 3600
    ))
}

async fn status(ingress: &str, token: &str) -> Res<(StatusCode, Option<String>)> {
    let mut request = get("/mcp")?;
    let value = format!("Bearer {token}").parse()?;
    request
        .headers_mut()
        .insert(hyper::header::AUTHORIZATION, value);
    let (status, headers, _) = h1(ingress, request).await?;
    let error = headers
        .get("tw-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    Ok((status, error))
}

fn two_a_minute() -> RateLimit {
    RateLimit {
        per_second: 2.0 / 60.0,
        burst: 2,
        ..RateLimit::default()
    }
}

#[tokio::test]
async fn a_client_over_its_budget_is_refused_and_others_are_not() -> Res<()> {
    let key = Signer::es256("k1")?;
    let ingress = gateway(&key, Some(two_a_minute())).await?;
    let claude = token(&key, Some("claude"), "agent-1")?;
    let other = token(&key, Some("other"), "agent-1")?;
    for _ in 0..2 {
        assert_eq!(status(&ingress, &claude).await?.0, StatusCode::OK);
    }
    assert_eq!(
        status(&ingress, &claude).await?,
        (StatusCode::TOO_MANY_REQUESTS, Some("TW-I014".to_owned())),
        "the third in a minute, from the same address as the others"
    );
    assert_eq!(
        status(&ingress, &other).await?.0,
        StatusCode::OK,
        "another client, same subject and address, has its own budget"
    );
    Ok(())
}

#[tokio::test]
async fn a_token_without_a_client_is_counted_by_its_subject() -> Res<()> {
    let key = Signer::es256("k1")?;
    let ingress = gateway(&key, Some(two_a_minute())).await?;
    let alice = token(&key, None, "alice")?;
    let bob = token(&key, None, "bob")?;
    for _ in 0..2 {
        assert_eq!(status(&ingress, &alice).await?.0, StatusCode::OK);
    }
    assert_eq!(
        status(&ingress, &alice).await?.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(status(&ingress, &bob).await?.0, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn without_a_per_client_limit_nothing_is_counted_per_client() -> Res<()> {
    let key = Signer::es256("k1")?;
    let ingress = gateway(&key, None).await?;
    let claude = token(&key, Some("claude"), "agent-1")?;
    for _ in 0..5 {
        assert_eq!(status(&ingress, &claude).await?.0, StatusCode::OK);
    }
    Ok(())
}
