// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

//! TEST-ONLY: an in-process Kubernetes API server for the operator's
//! tests, also standing in for Vault's PKI API. HTTPS with a fresh
//! `localhost` certificate; GET answers from a store of objects by path;
//! a server-side apply or a status patch is recorded and stored. It can
//! be told to answer a kind of request with a set status and body.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;
use tunnelward_crypto::{ClientAuth, KeyExchange, server_config};

use super::kube::Kube;

/// The API's state: objects by path, and every request seen.
#[derive(Default)]
pub(crate) struct FakeApi {
    objects: Mutex<HashMap<String, Value>>,
    seen: Mutex<Vec<String>>,
    headers: Mutex<Vec<hyper::HeaderMap>>,
    reply: Mutex<Option<(&'static str, StatusCode, String)>>,
}

impl FakeApi {
    /// Stores `object` at `path`.
    pub(crate) fn put(&self, path: &str, object: Value) {
        lock(&self.objects).insert(path.to_owned(), object);
    }

    /// The object at `path`, if one is stored.
    pub(crate) fn object(&self, path: &str) -> Option<Value> {
        lock(&self.objects).get(path).cloned()
    }

    /// Each request seen, as `METHOD path?query`.
    pub(crate) fn seen(&self) -> Vec<String> {
        lock(&self.seen).clone()
    }

    /// The `Authorization` header of each request seen.
    pub(crate) fn tokens(&self) -> Vec<String> {
        self.header(hyper::header::AUTHORIZATION.as_str())
    }

    /// The `name` header of each request seen, empty where it was absent.
    pub(crate) fn header(&self, name: &str) -> Vec<String> {
        let value = |h: &hyper::HeaderMap| {
            h.get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        lock(&self.headers).iter().map(value).collect()
    }

    /// Answers each request whose `METHOD path` contains `matching` with
    /// `status` and `body` from now on.
    pub(crate) fn refuse(&self, matching: &'static str, status: StatusCode, body: &'static str) {
        self.reply(matching, status, body.to_owned());
    }

    /// As [`FakeApi::refuse`], with a body made at run time.
    pub(crate) fn reply(&self, matching: &'static str, status: StatusCode, body: String) {
        *lock(&self.reply) = Some((matching, status, body));
    }

    fn answer(&self, method: &str, target: &str, body: &[u8]) -> (StatusCode, String) {
        let line = format!("{method} {target}");
        lock(&self.seen).push(line.clone());
        if let Some((matching, status, text)) = &*lock(&self.reply)
            && line.contains(matching)
        {
            return (*status, text.clone());
        }
        let path = target.split('?').next().unwrap_or_default();
        if method == "GET" {
            return self.object(path).map_or_else(
                || {
                    (
                        StatusCode::NOT_FOUND,
                        "{\"message\":\"not found\"}".to_owned(),
                    )
                },
                |v| (StatusCode::OK, v.to_string()),
            );
        }
        let mut value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        // An apply leaves the object's status alone, as the API server does.
        let kept = (!path.ends_with("/status"))
            .then(|| self.object(path))
            .flatten();
        if let Some(status) = kept.and_then(|old| old.get("status").cloned()) {
            value["status"] = status;
        }
        self.put(path, value);
        (StatusCode::OK, "{}".to_owned())
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Serves `api` on a fresh port: a client for it, and the folder that
/// holds its token and CA files.
pub(crate) async fn start(api: Arc<FakeApi>) -> (Kube, PathBuf) {
    let (server, dir) = listen(api).await;
    let kube = Kube::new(&server, dir.join("token"), &dir.join("ca.crt")).unwrap();
    (kube, dir)
}

/// Serves `api` on a fresh port: its `https://localhost:<port>` URL, and
/// a folder holding a token file (`token`) and its CA (`ca.crt`).
pub(crate) async fn listen(api: Arc<FakeApi>) -> (String, PathBuf) {
    let (identity, cert) = crate::devcert::self_signed("localhost", None).unwrap();
    let tls = server_config(
        identity,
        ClientAuth::None,
        KeyExchange::default(),
        &[b"http/1.1"],
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(serve(acceptor.clone(), tcp, api.clone()));
        }
    });
    let dir = std::env::temp_dir().join(format!("tw-fake-api-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("token"), "t0ken\n").unwrap();
    let pem = tunnelward_identity::enrol::pem("CERTIFICATE", &cert);
    std::fs::write(dir.join("ca.crt"), pem).unwrap();
    (format!("https://localhost:{port}"), dir)
}

/// HTTP/1.1 over TLS on one connection, answered by `api`.
async fn serve(acceptor: tokio_rustls::TlsAcceptor, tcp: tokio::net::TcpStream, api: Arc<FakeApi>) {
    let Ok(tls) = acceptor.accept(tcp).await else {
        return;
    };
    let service = service_fn(move |req: Request<Incoming>| {
        let api = api.clone();
        async move {
            lock(&api.headers).push(req.headers().clone());
            let method = req.method().to_string();
            let target = req
                .uri()
                .path_and_query()
                .map(ToString::to_string)
                .unwrap_or_default();
            let body = req
                .into_body()
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            let (status, text) = api.answer(&method, &target, &body);
            let mut response = Response::new(Full::new(Bytes::from(text)));
            *response.status_mut() = status;
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let _served = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(tls), service)
        .await;
}
