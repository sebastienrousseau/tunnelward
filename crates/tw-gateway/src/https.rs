// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Plain HTTPS (HTTP/1.1 over TLS 1.3): a GET for the public documents a
//! gateway reads, issuers' JWK Sets and providers' published ranges, a
//! JSON POST for a connector's enrolment, a form POST for an OIDC
//! token endpoint (approvals, ADR 0014), and a GET that presents a
//! client certificate, for the control plane's fleet listener.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Uri;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tunnelward_crypto::rustls::pki_types::ServerName;
use tunnelward_crypto::rustls::{ClientConfig, RootCertStore};
use tunnelward_crypto::{KeyExchange, client_config};

/// Longest a fetch may take.
const TIMEOUT: Duration = Duration::from_secs(10);

/// GETs the `https://` URL `url`, trusting `roots`, and returns a body of
/// at most `limit` bytes.
///
/// # Errors
///
/// A sentence naming the step that failed: the URL, connecting, TLS,
/// HTTP, a status other than 200, a body over `limit`, or the 10 s
/// timeout.
pub async fn https_get(
    url: &str,
    roots: Arc<RootCertStore>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let uri = https_uri(url)?;
    let request = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header(http::header::ACCEPT, "application/json")
        .body(Full::new(Bytes::new()))
        .map_err(|e| fail("request", &e))?;
    tokio::time::timeout(TIMEOUT, fetch(&uri, request, plain(roots)?, limit))
        .await
        .map_err(|_| "timed out".to_owned())?
}

/// [`https_get`] over `tls`, a client configuration that may present a
/// certificate. Its ALPN must offer `http/1.1`, or none.
///
/// # Errors
///
/// As [`https_get`].
pub async fn https_get_as(
    url: &str,
    tls: Arc<ClientConfig>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let uri = https_uri(url)?;
    let request = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header(http::header::ACCEPT, "application/json")
        .body(Full::new(Bytes::new()))
        .map_err(|e| fail("request", &e))?;
    tokio::time::timeout(TIMEOUT, fetch(&uri, request, tls, limit))
        .await
        .map_err(|_| "timed out".to_owned())?
}

/// [`https_get`] with extra request headers, such as a Vault token.
///
/// # Errors
///
/// As [`https_get`]; a header that is not a valid HTTP header.
pub async fn https_get_with(
    url: &str,
    headers: &[(&'static str, String)],
    roots: Arc<RootCertStore>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let uri = https_uri(url)?;
    let mut builder = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header(http::header::ACCEPT, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    let request = builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| fail("request", &e))?;
    tokio::time::timeout(TIMEOUT, fetch(&uri, request, plain(roots)?, limit))
        .await
        .map_err(|_| "timed out".to_owned())?
}

/// POSTs the JSON `body` to the `https://` URL `url`, trusting `roots`,
/// and returns a body of at most `limit` bytes.
///
/// # Errors
///
/// As [`https_get`]; a status other than 200 comes with the start of
/// the answer, which names the reason.
pub async fn https_post(
    url: &str,
    body: Vec<u8>,
    roots: Arc<RootCertStore>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    post(url, (body, "application/json"), &[], roots, limit).await
}

/// [`https_post`] with extra request headers, such as a Vault token.
///
/// # Errors
///
/// As [`https_post`]; a header that is not a valid HTTP header.
pub async fn https_post_with(
    url: &str,
    body: Vec<u8>,
    headers: &[(&'static str, String)],
    roots: Arc<RootCertStore>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    post(url, (body, "application/json"), headers, roots, limit).await
}

/// [`https_post`] with an `application/x-www-form-urlencoded` body, as an
/// OAuth token endpoint takes.
///
/// # Errors
///
/// As [`https_post`].
pub(crate) async fn https_post_form(
    url: &str,
    body: String,
    roots: Arc<RootCertStore>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let form = (body.into_bytes(), "application/x-www-form-urlencoded");
    post(url, form, &[], roots, limit).await
}

async fn post(
    url: &str,
    (body, content_type): (Vec<u8>, &'static str),
    headers: &[(&'static str, String)],
    roots: Arc<RootCertStore>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let uri = https_uri(url)?;
    let mut builder = Request::post(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header(http::header::CONTENT_TYPE, content_type)
        .header(http::header::ACCEPT, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    let request = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| fail("request", &e))?;
    tokio::time::timeout(TIMEOUT, fetch(&uri, request, plain(roots)?, limit))
        .await
        .map_err(|_| "timed out".to_owned())?
}

/// A client configuration trusting `roots`, with no certificate.
fn plain(roots: Arc<RootCertStore>) -> Result<Arc<ClientConfig>, String> {
    client_config(roots, None, KeyExchange::default(), &[b"http/1.1"])
        .map(Arc::new)
        .map_err(|e| fail("TLS", &e))
}

fn https_uri(url: &str) -> Result<Uri, String> {
    let uri: Uri = url.parse().map_err(|e| format!("URL {url:?}: {e}"))?;
    if uri.scheme_str() != Some("https") || uri.host().is_none() {
        return Err(format!("URL {url:?}: not an https:// URL"));
    }
    Ok(uri)
}

fn fail(what: &str, e: &dyn std::fmt::Display) -> String {
    format!("{what}: {e}")
}

async fn fetch(
    uri: &Uri,
    mut request: Request<Full<Bytes>>,
    tls_config: Arc<ClientConfig>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut sender = connect(uri, tls_config).await?;
    let host = uri.host().unwrap_or_default();
    let authority = uri.authority().map_or(host, http::uri::Authority::as_str);
    let value = http::HeaderValue::from_str(authority).map_err(|e| fail("host", &e))?;
    request.headers_mut().insert(http::header::HOST, value);
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| fail("HTTP", &e))?;
    let status = response.status();
    let body = Limited::new(response.into_body(), limit)
        .collect()
        .await
        .map_err(|e| fail("body", &*e))?
        .to_bytes();
    if status != http::StatusCode::OK {
        let text = String::from_utf8_lossy(&body[..body.len().min(300)]);
        return Err(format!("status {status}: {}", text.trim()));
    }
    Ok(body.to_vec())
}

/// An HTTP/1.1 connection to `uri`'s host over TLS 1.3 with `config`.
async fn connect(
    uri: &Uri,
    config: Arc<ClientConfig>,
) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>, String> {
    let stream = tls(uri, config).await?;
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| fail("HTTP", &e))?;
    tokio::spawn(conn);
    Ok(sender)
}

/// A TLS 1.3 stream to `uri`'s host and port with `config`.
async fn tls(
    uri: &Uri,
    config: Arc<ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
    let name = ServerName::try_from(host.to_owned()).map_err(|e| fail("host", &e))?;
    let tcp = TcpStream::connect((host, uri.port_u16().unwrap_or(443)))
        .await
        .map_err(|e| fail("connect", &e))?;
    TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|e| fail("TLS", &e))
}
