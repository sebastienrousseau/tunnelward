// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The read-only console on the admin API: the overview, a search of
//! the audit log, one request and its dispute bundle, every value
//! escaped, the admin API's check in front, and no script allowed.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use tunnelward_audit::dispute::{self, Bundle};
use tunnelward_audit::{Settings, Sink};
use tunnelward_crypto::composite::SigningKey;
use tunnelward_gateway::{AdminConfig, Gateway};
use tunnelward_policy::{Effect, Policy, Rule};

use common::ingress::{h1, ingress_config, start_ingress};
use common::{Res, registration, start_connector};

/// A tool name that would be markup if a page printed it raw.
const MARKUP: &str = "<script>alert(1)</script>";

struct Console {
    gateway: Gateway,
    ingress: String,
    sink: Arc<Sink>,
    path: PathBuf,
    _connector: tokio::task::JoinHandle<()>,
}

/// A gateway logging every line under a checkpoint, refusing `blocked`.
async fn console(name: &str) -> Res<Console> {
    let dir = std::env::temp_dir().join(format!(
        "tw-gw-console-{name}-{}-{}",
        std::process::id(),
        tunnelward_audit::now_ms()
    ));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("audit.jsonl");
    let (key, _) = SigningKey::generate()?;
    let mut settings = Settings::new(path.clone(), key, [9; 32]);
    settings.checkpoint_every = 1;
    let sink = Arc::new(Sink::open(settings)?);
    let policy = Policy {
        rules: vec![
            Rule::any(Effect::Permit),
            Rule {
                tools: vec!["blocked".into()],
                ..Rule::any(Effect::Forbid)
            },
        ],
        baseline: false,
        ..Policy::deny_by_default()
    };
    let mut config = ingress_config(|i| {
        i.policy = Some(Arc::new(policy) as Arc<dyn tunnelward_gateway::PolicyEngine>);
    })?;
    config.audit = Some(sink.clone());
    let (gateway, connectors, ingress) = start_ingress(config).await?;
    let connector = start_connector(&connectors, "echo", registration(1, &["mcp"], &[])).await?;
    Ok(Console {
        gateway,
        ingress,
        sink,
        path,
        _connector: connector,
    })
}

/// Calls `tool`; the request id.
async fn call(ingress: &str, tool: &str) -> Res<String> {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": {}}});
    let request = Request::post("/mcp")
        .header("host", "mcp.example.org")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))?;
    let (_, headers, _) = h1(ingress, request).await?;
    Ok(headers
        .get("tw-request-id")
        .ok_or("no id")?
        .to_str()?
        .to_owned())
}

/// Waits until the log holds `n` request lines and ends signed.
async fn logged(path: &PathBuf, n: usize) -> Res<()> {
    for _ in 0..500 {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let last = text.lines().last().unwrap_or_default();
        if text.matches("\"kind\":\"request\"").count() >= n && last.contains("\"checkpoint\"") {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Err("the log never got there".into())
}

/// `GET uri` on the console as `admin` from loopback: status, headers
/// and body.
async fn get(
    gateway: &Gateway,
    admin: &AdminConfig,
    uri: &str,
) -> Res<(StatusCode, hyper::HeaderMap, String)> {
    let request = Request::get(uri).body(())?;
    let answer = gateway.admin(admin, "127.0.0.1:9".parse()?, &request).await;
    let (parts, body) = answer.into_parts();
    let body = body.collect().await?.to_bytes();
    Ok((
        parts.status,
        parts.headers,
        String::from_utf8(body.to_vec())?,
    ))
}

#[tokio::test]
async fn the_overview_shows_connectors_and_the_log() -> Res<()> {
    let c = console("overview").await?;
    let admin = AdminConfig::default();
    let (status, headers, page) = get(&c.gateway, &admin, "/console").await?;
    assert_eq!(status, StatusCode::OK);
    assert!(headers["content-type"].to_str()?.starts_with("text/html"));
    let policy = headers["content-security-policy"].to_str()?;
    assert!(
        policy.contains("default-src 'none'") && !policy.contains("script-src"),
        "{policy}"
    );
    assert!(page.contains("<html lang=\"en\">") && page.contains("<main id=\"main\">"));
    assert!(
        page.contains("<td>mcp</td>"),
        "the connector's route: {page}"
    );
    assert!(
        page.contains(&c.path.display().to_string()),
        "the log's file"
    );
    assert!(!page.contains("<script"), "no script on any page");
    let (status, headers, css) = get(&c.gateway, &admin, "/console/style.css").await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["content-type"].to_str()?.starts_with("text/css") && css.contains(":focus-visible")
    );
    Ok(())
}

#[tokio::test]
async fn a_search_shows_matches_newest_first() -> Res<()> {
    let c = console("search").await?;
    let first = call(&c.ingress, "blocked").await?;
    let _ = call(&c.ingress, "read").await?;
    let last = call(&c.ingress, "blocked").await?;
    logged(&c.path, 3).await?;
    let uri = "/console/audit?decision=refused&tool=blocked";
    let (status, _, page) = get(&c.gateway, &AdminConfig::default(), uri).await?;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains("2 matched, newest 2 shown"), "{page}");
    let newest = page.find(&last).ok_or("no last")?;
    assert!(
        newest < page.find(&first).ok_or("no first")?,
        "newest first"
    );
    assert!(
        page.contains("<option value=\"refused\" selected>"),
        "the form keeps the query"
    );
    Ok(())
}

#[tokio::test]
async fn values_from_the_log_and_the_query_are_never_markup() -> Res<()> {
    let c = console("markup").await?;
    let _ = call(&c.ingress, MARKUP).await?;
    logged(&c.path, 1).await?;
    let admin = AdminConfig::default();
    let (_, _, page) = get(
        &c.gateway,
        &admin,
        "/console/audit?tool=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    )
    .await?;
    assert!(
        page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{page}"
    );
    assert!(
        !page.contains(MARKUP),
        "never markup, in the form or the table"
    );
    let (status, _, page) = get(
        &c.gateway,
        &admin,
        "/console/audit?tool=%3Cb%3E&since=yesterday",
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!page.contains("<b>"), "{page}");
    Ok(())
}

#[tokio::test]
async fn a_request_page_offers_a_bundle_that_checks() -> Res<()> {
    let c = console("request").await?;
    let id = call(&c.ingress, "blocked").await?;
    logged(&c.path, 1).await?;
    let admin = AdminConfig::default();
    let (status, _, page) = get(&c.gateway, &admin, &format!("/console/request?id={id}")).await?;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(
        page.contains("refused") && page.contains("Download the dispute bundle"),
        "{page}"
    );

    let (status, headers, body) =
        get(&c.gateway, &admin, &format!("/console/dispute?id={id}")).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        headers["content-disposition"]
            .to_str()?
            .starts_with("attachment; filename=\"dispute-")
    );
    let bundle: Bundle = serde_json::from_str(&body)?;
    let checked = dispute::check(&bundle, &[c.sink.public_key()])?;
    assert_eq!(checked.entry.request_id, id);

    let (status, _, _) = get(&c.gateway, &admin, "/console/request?id=nothing-like-it").await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn the_console_is_behind_the_admin_check_and_refuses_a_broken_log() -> Res<()> {
    let c = console("guarded").await?;
    let _ = call(&c.ingress, "read").await?;
    logged(&c.path, 1).await?;
    let token = AdminConfig::with_token("s3cret");
    let (status, _, _) = get(&c.gateway, &token, "/console/audit").await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token, no console");
    let request = Request::post("/console/audit").body(())?;
    let answer = c
        .gateway
        .admin(&AdminConfig::default(), "127.0.0.1:9".parse()?, &request)
        .await;
    assert_eq!(answer.status(), StatusCode::METHOD_NOT_ALLOWED, "read-only");

    c.sink.close();
    let text = std::fs::read_to_string(&c.path)?;
    std::fs::write(&c.path, text.replacen("\"forwarded\"", "\"refused\"", 1))?;
    let (status, _, page) = get(&c.gateway, &AdminConfig::default(), "/console/audit").await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(page.contains("does not verify"), "{page}");
    Ok(())
}
