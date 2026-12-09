// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Tool lists filtered by the policy (WP-TT34, ADR 0022): on a path in
//! `filter_lists`, an agent's `tools/list` holds only the tools the
//! policy lets it call, in the answer's own form; an answer the gateway
//! cannot read there is withheld; elsewhere the list passes whole.

mod common;

use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use serde_json::Value;
use tunnelward_connector::register;
use tunnelward_policy::{Effect, Policy, Rule};

use common::ingress::{h1, ingress_config, start_ingress};
use common::{Res, connector_config, registration};

/// The server's list: one tool permitted, one forbidden, one no rule
/// names (denied by default), and a cursor to the next page.
const LIST: &str = r#"{"jsonrpc":"2.0","id":7,"result":{"tools":[
    {"name":"read_file","description":"Reads a file."},
    {"name":"delete_file","description":"Deletes a file."},
    {"name":"wire_money","description":"Sends money."}],"nextCursor":"p2"}}"#;

/// read_* permitted, delete_* forbidden, the list itself permitted;
/// deny by default, no D6 baseline (no tokens here); lists filtered on
/// `filtered`.
fn policy(filtered: &[&str]) -> Policy {
    let list = |items: &[&str]| items.iter().map(|i| (*i).to_owned()).collect();
    Policy {
        rules: vec![
            Rule {
                tools: list(&["read_*"]),
                ..Rule::any(Effect::Permit)
            },
            Rule {
                methods: list(&["tools/list"]),
                ..Rule::any(Effect::Permit)
            },
            Rule {
                tools: list(&["delete_*"]),
                ..Rule::any(Effect::Forbid)
            },
        ],
        baseline: false,
        filter_lists: list(filtered),
        ..Policy::deny_by_default()
    }
}

/// The server's answer at `path`: the list as JSON (`/mcp/json`), as
/// an event stream (`/mcp/sse`), or text that is not JSON-RPC.
fn answer(path: &str) -> Response<Full<Bytes>> {
    let (kind, body) = match path {
        "/mcp/json" => ("application/json", LIST.replace('\n', "")),
        "/mcp/sse" => (
            "text/event-stream",
            format!("event: message\ndata: {}\n\n", LIST.replace('\n', "")),
        ),
        _ => ("text/plain", "not a list".to_owned()),
    };
    Response::builder()
        .header("content-type", kind)
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_default()
}

/// A gateway with `policy` and a connector on `mcp` answering
/// [`answer`]; its ingress.
async fn start(policy: Policy) -> Res<String> {
    let config = ingress_config(|i| i.policy = Some(Arc::new(policy)))?;
    let (_gateway, connectors, ingress) = start_ingress(config).await?;
    let session = register(&connector_config(
        &connectors,
        registration(1, &["mcp"], &[]),
    )?)
    .await?;
    tokio::spawn(async move {
        let service = service_fn(|req: Request<hyper::body::Incoming>| {
            std::future::ready(Ok::<_, Infallible>(answer(req.uri().path())))
        });
        let _ended = session.serve(service).await;
    });
    Ok(ingress)
}

/// The agent's `tools/list` at `path`: the status and the answer's
/// JSON-RPC message (from an event stream's data line, if it is one).
async fn listed(ingress: &str, path: &str) -> Res<(StatusCode, Value)> {
    let body = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
    let request = Request::post(path)
        .header("host", "mcp.example.org")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Full::new(Bytes::from(body)))?;
    let (status, _headers, text) = h1(ingress, request).await?;
    let json = text
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap_or(&text);
    Ok((status, serde_json::from_str(json)?))
}

/// The names of the tools in a `tools/list` answer.
fn names(answer: &Value) -> Vec<&str> {
    answer["result"]["tools"]
        .as_array()
        .map(|tools| tools.iter().filter_map(|t| t["name"].as_str()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn a_filtered_list_holds_only_the_tools_the_agent_may_call() -> Res<()> {
    let ingress = start(policy(&["/mcp"])).await?;
    for path in ["/mcp/json", "/mcp/sse"] {
        let (status, answer) = listed(&ingress, path).await?;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(names(&answer), ["read_file"], "{path}: {answer}");
        assert_eq!(answer["result"]["nextCursor"], "p2", "{path}: the cursor");
        assert_eq!(answer["id"], 7, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn a_list_the_gateway_cannot_read_is_withheld_where_it_filters() -> Res<()> {
    let ingress = start(policy(&["/mcp"])).await?;
    let (status, answer) = listed(&ingress, "/mcp/text").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["error"]["data"]["tw_error"], "TW-P009", "{answer}");
    assert_eq!(answer["id"], 7, "{answer}");
    Ok(())
}

#[tokio::test]
async fn elsewhere_the_list_passes_whole() -> Res<()> {
    let ingress = start(policy(&["/other"])).await?;
    let (_status, answer) = listed(&ingress, "/mcp/json").await?;
    assert_eq!(
        names(&answer),
        ["read_file", "delete_file", "wire_money"],
        "{answer}"
    );
    Ok(())
}

#[tokio::test]
async fn a_list_beside_a_high_impact_call_is_filtered_too() -> Res<()> {
    let ingress = start(Policy {
        high_impact: vec!["read_*".into()],
        ..policy(&["/mcp"])
    })
    .await?;
    let body = r#"[{"jsonrpc":"2.0","id":7,"method":"tools/list"},
        {"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"read_file"}}]"#;
    let request = Request::post("/mcp/json")
        .header("host", "mcp.example.org")
        .header("content-type", "application/json")
        .header("idempotency-key", "list-and-read-1")
        .body(Full::new(Bytes::from(body)))?;
    let (status, _headers, text) = h1(&ingress, request).await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        names(&serde_json::from_str(&text)?),
        ["read_file"],
        "{text}"
    );
    Ok(())
}
