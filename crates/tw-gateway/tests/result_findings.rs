// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Result findings in the audit log (WP-TT32A, ADR 0020): the findings
//! a connector names on its answer are written to the request's entry,
//! found by `audit search`, and never passed on to the agent.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, StatusCode};
use tunnelward_audit::Sink;
use tunnelward_audit::search::{self, Query};
use tunnelward_connector::register;
use tunnelward_mcp::inspect::{HEADER, Kind, Reported};

use common::ingress::{h1, ingress_config, start_ingress};
use common::{Res, audit_sink, connector_config, logged, registration};

/// What the connector names: one withheld finding, one passed, and a
/// value that is not a finding at all.
fn answer() -> Response<Full<Bytes>> {
    let withheld = Reported {
        tool: "fetch".into(),
        kind: Kind::Instruction,
        at: "/content/0/text".into(),
        withheld: true,
    };
    let passed = Reported {
        kind: Kind::Encoded,
        withheld: false,
        ..withheld.clone()
    };
    let error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"withheld","data":{"tw_error":"TW-C011"}}}"#;
    Response::builder()
        .header("content-type", "application/json")
        .header(HEADER, withheld.encode())
        .header(HEADER, passed.encode())
        .header(HEADER, "not a finding")
        .body(Full::new(Bytes::from(error)))
        .unwrap_or_default()
}

/// A gateway with an audit log and a connector answering [`answer`]:
/// its ingress, the sink and the log's path.
async fn start() -> Res<(String, Arc<Sink>, PathBuf)> {
    let (sink, path) = audit_sink("result-findings")?;
    let mut config = ingress_config(|_| {})?;
    config.audit = Some(sink.clone());
    let (_gateway, connectors, ingress) = start_ingress(config).await?;
    let session = register(&connector_config(
        &connectors,
        registration(1, &["mcp"], &[]),
    )?)
    .await?;
    tokio::spawn(async move {
        let service = hyper::service::service_fn(|_req| {
            std::future::ready(Ok::<_, std::convert::Infallible>(answer()))
        });
        let _ended = session.serve(service).await;
    });
    Ok((ingress, sink, path))
}

/// How many entries of the log at `path` match a finding of `kind` in
/// `tool`'s result.
fn found(path: &Path, key: &[u8], kind: &str, tool: &str) -> Res<u64> {
    let mut query = Query::default();
    query.finding = Some(kind.into());
    query.tool = Some(tool.into());
    Ok(search::search(path, &[key.to_vec()], &query)?.matched)
}

#[tokio::test]
async fn named_findings_are_audited_searchable_and_not_passed_on() -> Res<()> {
    let (ingress, sink, path) = start().await?;
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch"}}"#;
    let request = Request::post("/mcp")
        .header("host", "mcp.example.org")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))?;
    let (status, headers, text) = h1(&ingress, request).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("TW-C011"), "{text}");
    assert_eq!(headers.get(HEADER), None, "the agent saw the findings");

    let entries = logged(&sink, &path, "request")?;
    let findings = &entries.first().ok_or("no request entry")?["result_findings"];
    assert_eq!(
        findings,
        &serde_json::json!([
            { "tool": "fetch", "kind": "instructions", "at": "/content/0/text", "withheld": true },
            { "tool": "fetch", "kind": "encoded", "at": "/content/0/text", "withheld": false },
        ]),
        "{entries:?}"
    );

    let key = sink.public_key();
    assert_eq!(found(&path, &key, "instructions", "fetch")?, 1);
    assert_eq!(found(&path, &key, "hidden_unicode", "fetch")?, 0);
    assert_eq!(found(&path, &key, "instructions", "other")?, 0);
    Ok(())
}
