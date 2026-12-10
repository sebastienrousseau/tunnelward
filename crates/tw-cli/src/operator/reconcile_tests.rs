// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

use std::sync::Arc;

use hyper::StatusCode;
use serde_json::json;

use super::*;
use crate::operator::fake_api::{FakeApi, start};

const NS: &str = "prod";

fn list(plural: &str) -> String {
    format!("{API_PATH}/namespaces/{NS}/{plural}")
}

/// The API holding gateway `edge` (2 replicas, `ready` of them ready),
/// one binding and no policy.
fn cluster(ready: u64) -> Arc<FakeApi> {
    let api = Arc::new(FakeApi::default());
    let edge = json!({
        "metadata": {"name": "edge", "uid": "u-1", "generation": 3},
        "spec": {"replicas": 2, "tlsSecret": "edge-tls"}
    });
    let binding = json!({
        "metadata": {"name": "pay", "generation": 1},
        "spec": {"gateway": "edge", "identity": "spiffe://e.org/pay", "routes": ["mcp/pay"]}
    });
    api.put(&list("tunnelwardgateways"), json!({"items": [edge]}));
    api.put(&list("connectorbindings"), json!({"items": [binding]}));
    api.put(&list("routepolicies"), json!({"items": []}));
    let deployment = format!("/apis/apps/v1/namespaces/{NS}/deployments/edge");
    api.put(&deployment, json!({"status": {"readyReplicas": ready}}));
    api
}

async fn operator(api: &Arc<FakeApi>) -> Operator {
    let (kube, _dir) = start(api.clone()).await;
    Operator::new(kube, NS.into(), "img:1".into())
}

fn applies(api: &FakeApi) -> usize {
    api.seen()
        .iter()
        .filter(|r| r.contains("fieldManager=tunnelward-operator"))
        .count()
}

fn gateway_status(api: &FakeApi) -> Value {
    let at = format!("{API_PATH}/namespaces/{NS}/tunnelwardgateways/edge/status");
    api.object(&at).map_or(Value::Null, |v| v["status"].clone())
}

fn condition_named(status: &Value, kind: &str) -> Value {
    let conditions = status["conditions"].as_array().cloned().unwrap_or_default();
    conditions
        .into_iter()
        .find(|c| c["type"] == kind)
        .unwrap_or(Value::Null)
}

#[tokio::test]
async fn a_pass_applies_the_gateway_and_writes_its_status() {
    let api = cluster(2);
    let mut operator = operator(&api).await;
    operator.pass().await.unwrap();
    assert!(applies(&api) > 0, "{:?}", api.seen());
    let status = gateway_status(&api);
    assert_eq!(
        condition_named(&status, "Accepted")["status"],
        "True",
        "{status}"
    );
    let ready = condition_named(&status, "Ready");
    assert_eq!(ready["status"], "True", "{status}");
    assert_eq!(ready["message"], "2 of 2 replicas ready");
}

#[tokio::test]
async fn an_unchanged_gateway_is_not_applied_or_written_again_until_the_resync() {
    let api = cluster(1);
    let mut operator = operator(&api).await;
    operator.pass().await.unwrap();
    let (first, seen) = (applies(&api), api.seen().len());
    assert_eq!(
        condition_named(&gateway_status(&api), "Ready")["status"],
        "False"
    );
    operator.pass().await.unwrap();
    assert_eq!(applies(&api), first, "nothing changed");
    let patches = api.seen()[seen..]
        .iter()
        .filter(|r| r.starts_with("PATCH"))
        .count();
    assert_eq!(patches, 0, "no status written twice: {:?}", api.seen());
    operator.resync = Duration::ZERO;
    operator.pass().await.unwrap();
    assert_eq!(
        applies(&api),
        first * 2,
        "the resync applies everything again"
    );
}

#[tokio::test]
async fn missing_definitions_fail_the_pass() {
    let api = Arc::new(FakeApi::default());
    let error = operator(&api).await.pass().await.unwrap_err();
    assert!(
        error.ends_with("not found; are the CRDs installed?"),
        "{error}"
    );
}

#[tokio::test]
async fn an_item_that_does_not_parse_is_left_out() {
    let api = cluster(2);
    api.put(
        &list("tunnelwardgateways"),
        json!({"items": [{"metadata": {"name": "broken"}}]}),
    );
    operator(&api).await.pass().await.unwrap();
    assert_eq!(applies(&api), 0);
}

#[tokio::test]
async fn a_refused_apply_is_the_gateway_status() {
    let api = cluster(2);
    api.refuse(
        "fieldManager",
        StatusCode::FORBIDDEN,
        "{\"message\":\"no rights\"}",
    );
    operator(&api).await.pass().await.unwrap();
    let accepted = condition_named(&gateway_status(&api), "Accepted");
    assert_eq!(accepted["status"], "False");
    let message = accepted["message"].as_str().unwrap_or_default();
    assert!(message.ends_with("403 Forbidden: no rights"), "{message}");
}

#[tokio::test]
async fn a_refused_status_is_written_again_next_pass() {
    let api = cluster(2);
    api.refuse("/status", StatusCode::CONFLICT, "busy");
    let mut operator = operator(&api).await;
    operator.pass().await.unwrap();
    let writes = |api: &FakeApi| {
        api.seen()
            .iter()
            .filter(|r| r.ends_with("/edge/status"))
            .count()
    };
    assert_eq!(writes(&api), 1);
    operator.pass().await.unwrap();
    assert_eq!(writes(&api), 2, "not recorded as written");
}
