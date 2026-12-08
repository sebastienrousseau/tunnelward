// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The admin API (FR-9): health, readiness, inventory at both redaction
//! levels, Prometheus counters, drain, and the bearer token.

mod common;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tunnelward_gateway::{AdminAction, AdminConfig, AdminRequest, Gateway};

use common::{Res, eventually, gateway_config, registration, start, start_connector};

/// A gateway with one echo connector on `mcp/a`, and its admin API.
async fn admin_rig(admin: AdminConfig) -> Res<(Gateway, String)> {
    let (gateway, addr) = start(gateway_config()?).await?;
    let _connector =
        start_connector(&addr, "c", registration(7, &["mcp/a"], &["a.example"])).await?;
    eventually("the connector registered", || gateway.routes().len() == 1).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let admin_addr = listener.local_addr()?.to_string();
    let serving = gateway.clone();
    tokio::spawn(async move { serving.serve_admin(listener, admin).await });
    Ok((gateway, admin_addr))
}

/// Sends one request to the admin API and reads the answer.
async fn call(
    addr: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Res<(StatusCode, String)> {
    let io = TokioIo::new(TcpStream::connect(addr).await?);
    let (mut sender, connection) = http1::handshake(io).await?;
    tokio::spawn(connection);
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "admin");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = sender
        .send_request(request.body(Empty::<Bytes>::new())?)
        .await?;
    let status = response.status();
    let body = response.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8(body.to_vec())?))
}

#[tokio::test]
async fn health_and_readiness_answer() -> Res<()> {
    let (_gateway, admin) = admin_rig(AdminConfig::default()).await?;
    assert_eq!(
        call(&admin, Method::GET, "/healthz", None).await?,
        (StatusCode::OK, "ok\n".into())
    );
    assert_eq!(
        call(&admin, Method::GET, "/readyz", None).await?,
        (StatusCode::OK, "ready\n".into())
    );
    assert_eq!(
        call(&admin, Method::GET, "/nope", None).await?.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&admin, Method::POST, "/healthz", None).await?.0,
        StatusCode::METHOD_NOT_ALLOWED
    );
    Ok(())
}

#[tokio::test]
async fn a_gateway_not_serving_connectors_is_not_ready() -> Res<()> {
    let gateway = Gateway::new(gateway_config()?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let admin = listener.local_addr()?.to_string();
    let serving = gateway.clone();
    tokio::spawn(async move { serving.serve_admin(listener, AdminConfig::default()).await });
    assert_eq!(
        call(&admin, Method::GET, "/readyz", None).await?.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}

#[tokio::test]
async fn the_public_inventory_reveals_counts_only() -> Res<()> {
    let (_gateway, admin) = admin_rig(AdminConfig::default()).await?;
    let (status, body) = call(&admin, Method::GET, "/inventory", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        r#"{"connections":1,"connectors":1,"routes":1,"in_flight":0,"waiting":0,"draining":0}"#
    );
    for detail in ["127.0.0.1", "mcp/a", "a.example", "07070707"] {
        assert!(!body.contains(detail), "{detail} leaked: {body}");
    }
    Ok(())
}

#[tokio::test]
async fn the_internal_inventory_shows_each_connection() -> Res<()> {
    let (_gateway, admin) = admin_rig(AdminConfig::default()).await?;
    let (_, body) = call(&admin, Method::GET, "/inventory?redaction=internal", None).await?;
    for shown in [
        r#""peer":"127.0.0.1""#,
        r#""routes":["mcp/a"]"#,
        r#""domains":["a.example"]"#,
    ] {
        assert!(body.contains(shown), "{shown} missing: {body}");
    }
    assert!(
        body.contains(&format!(r#""connector":"{}""#, "07".repeat(16))),
        "{body}"
    );
    Ok(())
}

#[tokio::test]
async fn metrics_are_prometheus_text() -> Res<()> {
    let (_gateway, admin) = admin_rig(AdminConfig::default()).await?;
    let (status, body) = call(&admin, Method::GET, "/metrics", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("# TYPE tunnelward_connections gauge\ntunnelward_connections 1\n"),
        "{body}"
    );
    assert!(body.contains("tunnelward_in_flight 0\n"), "{body}");
    Ok(())
}

#[tokio::test]
async fn drain_by_route_empties_it() -> Res<()> {
    let (gateway, admin) = admin_rig(AdminConfig::default()).await?;
    let (status, body) = call(
        &admin,
        Method::POST,
        "/drain?route=mcp/a&deadline_ms=1000",
        None,
    )
    .await?;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"finished":1,"reset":0,"sessions":1}"#)
    );
    eventually("the route gone", || gateway.routes().is_empty()).await?;
    let (status, _) = call(
        &admin,
        Method::POST,
        "/drain?route=x&deadline_ms=600001",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        call(&admin, Method::POST, "/drain", None).await?.0,
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

#[tokio::test]
async fn a_token_is_required_when_set() -> Res<()> {
    let (_gateway, admin) = admin_rig(AdminConfig::with_token("s3cret")).await?;
    assert_eq!(
        call(&admin, Method::GET, "/healthz", None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&admin, Method::GET, "/healthz", Some("wrong"))
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&admin, Method::GET, "/healthz", Some("s3cret"))
            .await?
            .0,
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn dark_mode_is_set_listed_and_shown() -> Res<()> {
    let (_gateway, admin) = admin_rig(AdminConfig::default()).await?;
    let (status, body) = call(&admin, Method::POST, "/dark?route=mcp/a&on=true", None).await?;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"changed":true,"dark":["route:mcp/a"]}"#)
    );
    let (_, listed) = call(&admin, Method::GET, "/dark", None).await?;
    assert_eq!(listed, r#"{"dark":["route:mcp/a"]}"#);
    let (_, detail) = call(&admin, Method::GET, "/inventory?redaction=internal", None).await?;
    assert!(detail.contains(r#""dark":true"#), "{detail}");
    let (_, off) = call(&admin, Method::POST, "/dark?route=mcp/a&on=false", None).await?;
    assert_eq!(off, r#"{"changed":true,"dark":[]}"#);
    for bad in ["/dark?route=mcp/a", "/dark?on=true", "/dark?route=x&on=yes"] {
        assert_eq!(
            call(&admin, Method::POST, bad, None).await?.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    Ok(())
}

/// Answers each admin action as `answer` says, recording what was asked.
fn handler(
    answer: fn(AdminAction) -> Result<String, String>,
) -> (
    tokio::sync::mpsc::Sender<AdminRequest>,
    std::sync::Arc<std::sync::Mutex<Vec<AdminAction>>>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<AdminRequest>(4);
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = asked.clone();
    tokio::spawn(async move {
        while let Some(request) = rx.recv().await {
            let _sent = request.reply.send(answer(request.action));
            if let Ok(mut seen) = seen.lock() {
                seen.push(request.action);
            }
        }
    });
    (tx, asked)
}

/// Each action done, saying what was done.
fn done(action: AdminAction) -> Result<String, String> {
    match action {
        AdminAction::Reload => Ok("reloaded".into()),
        AdminAction::RotateKeys => Ok("key:0123456789abcdef".into()),
        _ => Err("unknown".into()),
    }
}

/// Fails unless `method path` answers `want` with `text` in the body.
async fn answers(admin: &str, method: Method, path: &str, want: StatusCode, text: &str) -> Res<()> {
    let (status, body) = call(admin, method, path, None).await?;
    assert_eq!(status, want, "{path}: {body}");
    assert!(body.contains(text), "{path}: {body}");
    Ok(())
}

#[tokio::test]
async fn reload_and_rotate_are_handed_to_the_embedder() -> Res<()> {
    let (tx, asked) = handler(done);
    let mut config = AdminConfig::default();
    config.actions = Some(tx);
    let (_gateway, admin) = admin_rig(config).await?;

    answers(
        &admin,
        Method::POST,
        "/policy/reload",
        StatusCode::OK,
        "\"done\":\"reloaded\"",
    )
    .await?;
    answers(
        &admin,
        Method::POST,
        "/keys/rotate",
        StatusCode::OK,
        "key:0123456789abcdef",
    )
    .await?;
    answers(
        &admin,
        Method::GET,
        "/keys/rotate",
        StatusCode::METHOD_NOT_ALLOWED,
        "",
    )
    .await?;
    eventually("both were asked, in order", || {
        asked
            .lock()
            .is_ok_and(|a| *a == [AdminAction::Reload, AdminAction::RotateKeys])
    })
    .await
}

#[tokio::test]
async fn a_refused_or_unavailable_action_says_why() -> Res<()> {
    let (tx, _) = handler(|_| Err("gateway.toml: [audit] key: no such file".into()));
    let mut config = AdminConfig::default();
    config.actions = Some(tx);
    let (_gateway, admin) = admin_rig(config).await?;
    let (status, body) = call(&admin, Method::POST, "/keys/rotate", None).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("no such file"), "{body}");

    let (_gateway, admin) = admin_rig(AdminConfig::default()).await?;
    let (status, _) = call(&admin, Method::POST, "/policy/reload", None).await?;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "nothing handles it");
    Ok(())
}
