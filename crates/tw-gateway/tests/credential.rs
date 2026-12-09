// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The credential the connector holds (WP-TT34, ADR 0022), captured on
//! every hop: the target gets the connector's value, rotated without a
//! restart; what the gateway sends the connector, and what the agent
//! gets back, never hold it; a copy the agent sends never reaches the
//! target.

mod common;

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tunnelward_connector::{Credential, Forward, Target, register};
use tunnelward_gateway::Gateway;

use common::{Res, WAIT, connector_config, gateway_config, registration, start};

/// What one hop carried: the `Authorization` value of each request.
type Seen = Arc<Mutex<Vec<String>>>;

fn note(seen: &Seen, headers: &http::HeaderMap) {
    let value = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-");
    if let Ok(mut all) = seen.lock() {
        all.push(value.to_owned());
    }
}

fn all(seen: &Seen) -> Vec<String> {
    seen.lock().map(|all| all.clone()).unwrap_or_default()
}

/// A target that notes what it got and answers with its headers'
/// names, never their values.
async fn target(seen: Seen) -> Res<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = seen.clone();
            let service = service_fn(move |req: Request<Incoming>| {
                note(&seen, req.headers());
                let names: Vec<&str> = req.headers().keys().map(http::HeaderName::as_str).collect();
                let body = Full::new(Bytes::from(names.join(",")));
                std::future::ready(Ok::<_, Infallible>(Response::new(body)))
            });
            tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
        }
    });
    Ok(addr)
}

/// A gateway and a connector holding the credential `value` sends:
/// what the connector got from the gateway is noted in `tunnel`.
async fn tunnel(target: String, value: watch::Receiver<HeaderValue>, tunnel: Seen) -> Res<Gateway> {
    let (gateway, addr) = start(gateway_config()?).await?;
    let session = register(&connector_config(&addr, registration(1, &["mcp"], &[]))?).await?;
    let forward = Forward::new(Target::Http { addr: target }, WAIT)
        .with_request_hook(Arc::new(move |req| note(&tunnel, req.headers())))
        .with_credential(Credential::new(AUTHORIZATION, value));
    tokio::spawn(async move {
        let _ended = session.serve(forward).await;
    });
    Ok(gateway)
}

/// An agent's request carrying its own copy of the header: the answer's
/// headers and body as one text.
async fn call(gateway: &Gateway) -> Res<String> {
    let request = Request::get("http://app.example/mcp/x")
        .header(AUTHORIZATION, "Bearer the-agents-copy")
        .body(Full::new(Bytes::new()))?;
    let response = tokio::time::timeout(WAIT, gateway.send(request)).await??;
    let headers = format!("{:?}", response.headers());
    let body = response.into_body().collect().await?.to_bytes();
    Ok(format!("{headers} {}", String::from_utf8_lossy(&body)))
}

#[tokio::test]
async fn the_credential_reaches_only_the_target_and_rotates_in_place() -> Res<()> {
    let (at_target, in_tunnel) = (Seen::default(), Seen::default());
    let (rotate, value) = watch::channel(HeaderValue::from_static("Bearer first-secret"));
    let gateway = tunnel(target(at_target.clone()).await?, value, in_tunnel.clone()).await?;

    let answer = call(&gateway).await?;
    rotate.send(HeaderValue::from_static("Bearer second-secret"))?;
    let rotated = call(&gateway).await?;

    assert_eq!(
        all(&at_target),
        ["Bearer first-secret", "Bearer second-secret"],
        "the target gets the connector's value, never the agent's copy"
    );
    assert_eq!(
        all(&in_tunnel),
        ["Bearer the-agents-copy", "Bearer the-agents-copy"],
        "the gateway never carries the credential"
    );
    for text in [answer, rotated] {
        assert!(
            text.contains("authorization"),
            "the target saw the header: {text}"
        );
        assert!(
            !text.contains("secret"),
            "the agent got the credential: {text}"
        );
    }
    Ok(())
}
