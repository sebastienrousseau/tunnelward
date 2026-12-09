// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The agent-facing request path (FR-2, G12, G13).
//!
//! [`Ingress`] is a hyper service for one client connection: it resolves
//! the client (FR-11), applies the limits, buffers the request body up to
//! `max_body`, restates the forwarding headers, and sends the request
//! through a connector. The response streams back. Embedders mount it in
//! their own server with [`Gateway::ingress`]; [`Gateway::serve_ingress`]
//! is the ready-made listener.

use core::future::Future;
use core::pin::Pin;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;

use crate::answers::{json, metadata, preflight, ready, stamp_request_id};
use crate::audit::Decision;
use crate::auth;
use crate::cors::{self, Cors};
use crate::enrol;
use crate::forwarding::{Stamp, rewrite};
use crate::idempotent;
use crate::provenance;
use crate::refusal::{Refusal, refusal_for};
use crate::{ClientAddr, Gateway, RequestInfo, ResponseBody};

mod approve;
mod judge;
mod respond;

/// The ingress response body: a connector's stream, or the gateway's own
/// short answer.
pub type IngressBody = BoxBody<Bytes, hyper::Error>;

/// The ingress service for one client connection. Cloning is cheap.
#[derive(Clone, Debug)]
pub struct Ingress {
    gateway: Gateway,
    peer: SocketAddr,
    secure: bool,
    /// SHA-256 of the client's TLS certificate, when it sent one.
    client_cert: Option<[u8; 32]>,
    /// The TLS key exchange group the client negotiated.
    tls_group: Option<&'static str>,
}

impl core::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Gateway").finish_non_exhaustive()
    }
}

impl Gateway {
    /// The ingress service for a client connection from `peer` (after any
    /// PROXY header). `secure` says whether the client used TLS, for the
    /// `proto` the connector is told.
    #[must_use]
    pub fn ingress(&self, peer: SocketAddr, secure: bool) -> Ingress {
        Ingress {
            gateway: self.clone(),
            peer,
            secure,
            client_cert: None,
            tls_group: None,
        }
    }
}

impl Ingress {
    /// The same service for a client that presented the TLS certificate
    /// `der`, which a token bound to it (RFC 8705) must name.
    #[must_use]
    pub fn with_client_certificate(mut self, der: &[u8]) -> Self {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
        self.client_cert = digest.as_ref().try_into().ok();
        self
    }

    /// The gateway this service sends to.
    pub(crate) fn gateway(&self) -> &Gateway {
        &self.gateway
    }

    /// The same service for a client that negotiated the TLS key
    /// exchange `group`, which telemetry reports.
    #[must_use]
    pub fn with_tls_group(mut self, group: Option<&'static str>) -> Self {
        self.tls_group = group;
        self
    }
}

impl hyper::service::Service<Request<Incoming>> for Ingress {
    type Response = Response<IngressBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn call(&self, request: Request<Incoming>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move { Ok(this.handle(request).await) })
    }
}

/// A forwarded request's answer: streamed from the connector, or held
/// whole by the gateway.
enum Forwarded {
    Stream(Response<ResponseBody>),
    Ready(Response<Full<Bytes>>),
}

/// The response header naming a refusal's error id.
const TW_ERROR: http::HeaderName = http::HeaderName::from_static("tw-error");

impl Ingress {
    /// What observers and the audit log know of `request` on arrival.
    fn info(&self, request: &Request<Incoming>) -> RequestInfo {
        let inner = &self.gateway.inner;
        let ingress = &inner.config.ingress;
        let client = ClientAddr::resolve(self.peer, request.headers(), &ingress.trusted_proxies);
        let provider = ingress
            .providers
            .as_ref()
            .and_then(|p| p.lookup(client.client));
        let headers = request.headers();
        RequestInfo {
            id: inner.next_request.fetch_add(1, Ordering::Relaxed),
            method: request.method().clone(),
            uri: request.uri().clone(),
            client,
            request_id: provenance::request_id(),
            user_agent: provenance::declared(headers, "user-agent"),
            traceparent: provenance::traceparent(headers),
            trace: provenance::Trace::of(provenance::traceparent(headers).as_deref()),
            mcp_session: provenance::declared(headers, tunnelward_mcp::SESSION_HEADER),
            client_id: None,
            subject: None,
            provider,
            evidence: tunnelward_policy::Evidence::Declared,
            mismatches: Vec::new(),
            risk: None,
            route: None,
            tls_group: self.tls_group,
            trail: crate::audit::Trail {
                host: (request.uri().host().map(str::to_owned))
                    .or_else(|| provenance::declared(headers, "host")),
                client_cert: self.client_cert,
                ..crate::audit::Trail::default()
            },
        }
    }

    async fn handle(self, request: Request<Incoming>) -> Response<IngressBody> {
        let started = Instant::now();
        let ingress = &self.gateway.inner.config.ingress;
        let mut info = self.info(&request);
        // The route the request is aimed at, for metrics and spans; the
        // request is routed again when it is sent.
        info.route = (self.gateway).route_of(info.trail.host.as_deref(), request.uri().path());
        for o in &ingress.observers {
            o.on_request(&info);
        }
        if let Some(enrolment) = &ingress.enrolment
            && enrol::is_enrolment_path(request.uri().path())
        {
            return self.enrol(enrolment, request, info, started).await;
        }
        if let Some(approvals) = self.approvals_for(&request) {
            return self.approval(&approvals, request, info, started).await;
        }
        if let Some(response) = self.metadata(&request, &info) {
            return self.audited(response, &info, Decision::Answered, None, started);
        }
        self.by_origin(request, info, started).await
    }

    /// Answers a CORS preflight or a refused origin itself, and serves
    /// the rest, with the CORS headers an allowed origin gets.
    async fn by_origin(
        &self,
        request: Request<Incoming>,
        info: RequestInfo,
        started: Instant,
    ) -> Response<IngressBody> {
        let cors = cors::decide(&self.gateway.inner.config.ingress.cors, &request);
        let mut response = match cors {
            Cors::Preflight(ref headers) => {
                let response = preflight(headers, &info);
                self.audited(response, &info, Decision::Answered, Some(&[]), started)
            }
            Cors::Refused => {
                let refusal = Refusal::new("TW-I007", StatusCode::FORBIDDEN, "origin not allowed");
                self.refuse(&info, &refusal, started)
            }
            Cors::None | Cors::Allowed(_) => self.serve(request, info, started).await,
        };
        if let Cors::Allowed(headers) = cors {
            response.headers_mut().extend(headers);
        }
        response
    }

    /// The protected-resource metadata, when agent auth is on and
    /// `request` asks for it.
    fn metadata(
        &self,
        request: &Request<Incoming>,
        info: &RequestInfo,
    ) -> Option<Response<IngressBody>> {
        let auth = self.gateway.inner.config.ingress.agent_auth.as_ref()?;
        auth::is_metadata_request(auth, request.method(), request.uri().path())
            .then(|| metadata(auth, info))
    }

    /// Authorises, then forwards: the path of every request that is not
    /// a CORS preflight or the metadata document.
    async fn serve(
        &self,
        request: Request<Incoming>,
        mut info: RequestInfo,
        started: Instant,
    ) -> Response<IngressBody> {
        let outcome = match self.check(&request, &mut info).await {
            Ok(()) => self.forward(request, &mut info).await,
            Err(refusal) => Err(refusal),
        };
        match outcome {
            Ok(Forwarded::Stream(response)) => self.observed(response, info, started),
            Ok(Forwarded::Ready(response)) => {
                let observers = &self.gateway.inner.config.ingress.observers;
                let (parts, body) = response.into_parts();
                let body = body
                    .collect()
                    .await
                    .map(http_body_util::Collected::to_bytes)
                    .unwrap_or_default();
                let held = Response::from_parts(parts, Full::new(body.clone()));
                let response = ready(observers, held, &info, started);
                self.audited(response, &info, Decision::Forwarded, Some(&body), started)
            }
            Err(refusal) => self.refuse(&info, &refusal, started),
        }
    }

    /// Answers an enrolment or renewal (connector bootstrap): rate
    /// limited like any request, never forwarded.
    async fn enrol(
        &self,
        enrolment: &crate::Enrolment,
        request: Request<Incoming>,
        info: RequestInfo,
        started: Instant,
    ) -> Response<IngressBody> {
        let answered = match self.admit(&request, &info).await {
            Ok(()) => enrol::respond(enrolment, request).await,
            Err(refusal) => Err(refusal),
        };
        match answered {
            Ok(body) => {
                for o in &self.gateway.inner.config.ingress.observers {
                    o.on_response(&info, StatusCode::OK, started.elapsed());
                }
                let digest_of = body.clone();
                let response = json(body, &info);
                self.audited(
                    response,
                    &info,
                    Decision::Answered,
                    Some(&digest_of),
                    started,
                )
            }
            Err(refusal) => self.refuse(&info, &refusal, started),
        }
    }

    /// Admits, buffers and decides `request`, then sends it on: once
    /// only, for a high-impact tool (FR-13).
    async fn forward(
        &self,
        request: Request<Incoming>,
        info: &mut RequestInfo,
    ) -> Result<Forwarded, Refusal> {
        let ingress = &self.gateway.inner.config.ingress;
        self.admit(&request, info).await?;
        let (request, body) = self.buffer(request).await?;
        crate::mismatch::from_body(info, &body);
        if self.gateway.inner.config.audit.is_some() {
            crate::audit::body(info, &body);
        }
        self.envelope(&request, &body, info);
        let high_impact = self.judge(&request, &body, info).await?;
        let request = self.restate(request, info);
        if high_impact {
            let key = idempotent::key(&request, info)?;
            let once = idempotent::send(
                &self.gateway,
                &key,
                (request, &body),
                ingress.request_timeout,
            );
            return once.await.map(Forwarded::Ready);
        }
        match tokio::time::timeout(ingress.request_timeout, self.gateway.send(request)).await {
            Ok(Ok(response)) => Ok(Forwarded::Stream(response)),
            Ok(Err(error)) => Err(refusal_for(&error)),
            Err(_) => Err(Refusal::new(
                "TW-I006",
                StatusCode::GATEWAY_TIMEOUT,
                "no response within the request timeout",
            )),
        }
    }

    /// With [`crate::AgentAuth`] on, admits only a request whose token
    /// passes, and whose token and `DPoP` proof are not replays; records
    /// its client id.
    async fn authorise(
        &self,
        request: &Request<Incoming>,
        info: &mut RequestInfo,
    ) -> Result<bool, Refusal> {
        let config = &self.gateway.inner.config;
        let Some(auth) = &config.ingress.agent_auth else {
            return Ok(false);
        };
        let parts = auth::Request {
            method: request.method(),
            path: request.uri().path(),
            headers: request.headers(),
            client_cert: self.client_cert.as_ref(),
        };
        let principal = auth::authorise_once(auth, config.state.as_ref(), &parts)
            .await
            .map_err(|r| Refusal {
                challenge: r.challenge,
                ..Refusal::new(r.id, r.status, r.reason)
            })?;
        info.client_id = principal.client_id;
        info.subject = principal.subject;
        Ok(principal.bound)
    }

    /// Every check on who sent `request`: the agent's token, then its
    /// Web Bot Auth signature.
    async fn check(
        &self,
        request: &Request<Incoming>,
        info: &mut RequestInfo,
    ) -> Result<(), Refusal> {
        let bound = self.authorise(request, info).await?;
        self.limit_client(info).await?;
        let config = &self.gateway.inner.config;
        if let Some(bot_auth) = &config.ingress.bot_auth {
            crate::botauth::identify(&self.gateway, bot_auth, request, info).await?;
        }
        info.evidence = crate::policy::evidence(info, bound);
        crate::mismatch::from_user_agent(info);
        Ok(())
    }

    /// Counts the request against its OAuth client's budget (G13): the
    /// token's `client_id`, else its `sub`. A request with no token, or a
    /// gateway with no per-client limit, is not counted.
    async fn limit_client(&self, info: &RequestInfo) -> Result<(), Refusal> {
        let inner = &self.gateway.inner;
        let (Some(limit), Some(client)) = (
            &inner.clients,
            info.client_id.as_ref().or(info.subject.as_ref()),
        ) else {
            return Ok(());
        };
        let state = inner.config.state.as_ref();
        limit
            .check(state, client.clone(), Instant::now())
            .await
            .map_err(|wait| Refusal {
                retry_after: Some(wait),
                ..Refusal::new(
                    "TW-I014",
                    StatusCode::TOO_MANY_REQUESTS,
                    "the client is over its rate limit",
                )
            })
    }

    /// Checks that cost nothing: URL length, declared body size, rate.
    async fn admit(&self, request: &Request<Incoming>, info: &RequestInfo) -> Result<(), Refusal> {
        let ingress = &self.gateway.inner.config.ingress;
        if request.uri().to_string().len() > ingress.max_url_len {
            return Err(Refusal::new(
                "TW-I001",
                StatusCode::URI_TOO_LONG,
                "URL over the limit",
            ));
        }
        let declared = request
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        if declared.is_some_and(|n| n > ingress.max_body as u64) {
            return Err(Refusal::new(
                "TW-I002",
                StatusCode::PAYLOAD_TOO_LARGE,
                "declared body over the limit",
            ));
        }
        let inner = &self.gateway.inner;
        inner
            .limiter
            .check(
                inner.config.state.as_ref(),
                info.client.client,
                Instant::now(),
            )
            .await
            .map_err(|wait| Refusal {
                retry_after: Some(wait),
                ..Refusal::new("TW-I004", StatusCode::TOO_MANY_REQUESTS, "rate limit")
            })
    }

    /// Reads the body, stopping at `max_body`; returns it beside the request.
    async fn buffer(
        &self,
        request: Request<Incoming>,
    ) -> Result<(Request<Full<Bytes>>, Bytes), Refusal> {
        let max = self.gateway.inner.config.ingress.max_body;
        let (parts, body) = request.into_parts();
        let collected = Limited::new(body, max).collect().await.map_err(|e| {
            if e.is::<LengthLimitError>() {
                Refusal::new(
                    "TW-I003",
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body over the limit",
                )
            } else {
                Refusal::new("TW-I005", StatusCode::BAD_REQUEST, "request body failed")
            }
        })?;
        let body = collected.to_bytes();
        Ok((Request::from_parts(parts, Full::new(body.clone())), body))
    }

    /// States the resolved client in the forwarding headers.
    fn restate(
        &self,
        mut request: Request<Full<Bytes>>,
        info: &RequestInfo,
    ) -> Request<Full<Bytes>> {
        let ingress = &self.gateway.inner.config.ingress;
        let host = request
            .uri()
            .authority()
            .map(|a| a.as_str().to_owned())
            .or_else(|| {
                request
                    .headers()
                    .get(HOST)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned)
            });
        let stamp = Stamp {
            client: info.client.client,
            proto: if self.secure { "https" } else { "http" },
            host: host.as_deref(),
            via: &ingress.via_name,
            http_version: if request.version() == Version::HTTP_2 {
                "2"
            } else {
                "1.1"
            },
            legacy: ingress.legacy_forwarded,
        };
        rewrite(request.headers_mut(), &stamp);
        stamp_request_id(request.headers_mut(), info);
        if ingress.otlp.is_some() {
            // The gateway's span is exported: the connector's work is its
            // child, not the client's.
            if let Ok(parent) = http::HeaderValue::from_str(&info.trace.traceparent()) {
                request.headers_mut().insert("traceparent", parent);
            }
        }
        if ingress.agent_auth.is_some() {
            // The token and its DPoP proof are for the gateway; passing
            // them on is forbidden.
            request.headers_mut().remove(AUTHORIZATION);
            request.headers_mut().remove("dpop");
        }
        request
    }

    /// Tells observers the MCP envelope of a JSON POST, if it is one.
    fn envelope(&self, request: &Request<Full<Bytes>>, body: &Bytes, info: &RequestInfo) {
        let observers = &self.gateway.inner.config.ingress.observers;
        let json = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(tunnelward_mcp::is_json);
        if observers.is_empty() || request.method() != Method::POST || !json {
            return;
        }
        if let Ok(envelope) = tunnelward_mcp::parse(body) {
            for o in observers {
                o.on_envelope(info, &envelope);
            }
        }
    }
}
