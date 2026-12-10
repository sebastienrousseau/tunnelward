// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::operator::fake_api::{FakeApi, start};

#[test]
fn only_an_https_server_with_a_host_is_taken() {
    let ca = Path::new("/nonexistent/ca.crt");
    let token = PathBuf::from("/nonexistent/token");
    for (server, said) in [
        (
            "http://k8s:6443",
            "server http://k8s:6443/: give https://host:port",
        ),
        ("https:///x", "server \"https:///x\": "),
        ("not a uri", "server \"not a uri\": "),
    ] {
        let error = Kube::new(server, token.clone(), ca)
            .err()
            .unwrap_or_default();
        assert!(error.starts_with(said), "{server}: {error}");
    }
}

#[test]
fn outside_a_pod_the_cluster_is_not_found() {
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some() {
        return; // inside a pod, where this would find the cluster
    }
    let error = Kube::in_cluster().err().unwrap_or_default();
    assert_eq!(
        error,
        "KUBERNETES_SERVICE_HOST is not set: not in a pod? give --server"
    );
}

#[test]
fn a_refusal_names_the_api_message_or_the_start_of_the_body() {
    let json = failure(
        "GET",
        "/x",
        StatusCode::FORBIDDEN,
        br#"{"message":"no rights"}"#,
    );
    assert_eq!(json, "GET /x: 403 Forbidden: no rights");
    let text = failure("GET", "/x", StatusCode::BAD_GATEWAY, &[b'a'; 300]);
    assert_eq!(
        text,
        format!("GET /x: 502 Bad Gateway: {}", "a".repeat(200))
    );
}

#[tokio::test]
async fn get_reads_an_object_or_none_and_names_a_bad_answer() {
    let api = Arc::new(FakeApi::default());
    api.put("/api/v1/x", json!({"a": 1}));
    let (kube, dir) = start(api.clone()).await;
    assert_eq!(kube.get("/api/v1/x").await.unwrap(), Some(json!({"a": 1})));
    assert_eq!(kube.get("/api/v1/none").await.unwrap(), None);
    api.refuse("/api/v1/x", StatusCode::OK, "not json");
    let error = kube.get("/api/v1/x").await.unwrap_err();
    assert!(error.starts_with("GET /api/v1/x: expected"), "{error}");
    api.refuse(
        "/api/v1/x",
        StatusCode::UNAUTHORIZED,
        "{\"message\":\"who\"}",
    );
    let error = kube.get("/api/v1/x").await.unwrap_err();
    assert_eq!(error, "GET /api/v1/x: 401 Unauthorized: who");
    std::fs::remove_file(dir.join("token")).unwrap();
    let error = kube.get("/api/v1/x").await.unwrap_err();
    assert!(
        error.starts_with(&format!("{}: ", dir.join("token").display())),
        "{error}"
    );
}

#[tokio::test]
async fn the_token_is_read_for_every_request() {
    let api = Arc::new(FakeApi::default());
    let (kube, dir) = start(api.clone()).await;
    kube.apply("/a", &json!({"k": 1})).await.unwrap();
    std::fs::write(dir.join("token"), "rotated").unwrap();
    kube.status("/a", &json!({"ok": true})).await.unwrap();
    assert_eq!(
        api.object("/a/status"),
        Some(json!({"status": {"ok": true}}))
    );
    let seen = api.seen();
    assert_eq!(
        seen[0],
        "PATCH /a?fieldManager=tunnelward-operator&force=true"
    );
    assert_eq!(seen[1], "PATCH /a/status");
    assert_eq!(
        api.tokens(),
        ["Bearer t0ken", "Bearer rotated"],
        "trimmed, and read again"
    );
}

#[tokio::test]
async fn a_server_that_is_not_there_fails_to_connect() {
    let api = Arc::new(FakeApi::default());
    let (_, dir) = start(api).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let kube = Kube::new(
        &format!("https://localhost:{port}"),
        dir.join("token"),
        &dir.join("ca.crt"),
    )
    .unwrap();
    let error = kube.get("/x").await.unwrap_err();
    assert!(error.starts_with("connect: "), "{error}");
}
