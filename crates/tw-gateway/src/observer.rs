// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Hooks into every ingress request (G11), for metrics, logs and audit.
//! OpenTelemetry (v0.0.16) is built on the same hooks.

use core::fmt;
use std::time::Duration;

use http::{Method, StatusCode, Uri};

use tunnelward_mcp::Envelope;

use crate::ClientAddr;

/// One ingress request, as observers see it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RequestInfo {
    /// Unique per gateway process, in arrival order.
    pub id: u64,
    /// The request method.
    pub method: Method,
    /// The request URI, as the client sent it.
    pub uri: Uri,
    /// Who sent it (FR-11).
    pub client: ClientAddr,
    /// The request's id, a ULID: sent to the connector and back to the
    /// client in `tw-request-id`.
    pub request_id: String,
    /// `User-Agent`, as the client declares it (at most 256 bytes).
    pub user_agent: Option<String>,
    /// A well-formed W3C `traceparent` header, when the client sent one.
    pub traceparent: Option<String>,
    /// The trace the request's span belongs to: the client's, else new.
    pub trace: crate::Trace,
    /// The MCP session (`Mcp-Session-Id`), when the client sent one.
    pub mcp_session: Option<String>,
    /// The OAuth client the agent's token names (`client_id`, else
    /// `azp`), once [`crate::AgentAuth`] has checked it.
    pub client_id: Option<String>,
    /// The token's `sub`, once [`crate::AgentAuth`] has checked it.
    pub subject: Option<String>,
    /// Whom the token's `sub` names, once [`crate::AgentAuth`] has
    /// checked it.
    pub subject_kind: Option<tunnelward_policy::SubjectKind>,
    /// Who acts for the subject when the token is delegated (RFC 8693
    /// `act`), current actor first; empty otherwise.
    pub actors: Vec<String>,
    /// The provider whose published ranges hold the client address
    /// (FR-12, network-level evidence only).
    pub provider: Option<crate::ProviderTag>,
    /// How well the sender is known (FR-14), once the token and any
    /// signature have been checked.
    pub evidence: tunnelward_policy::Evidence,
    /// What the request claims about itself and the evidence does not
    /// back (FR-14): a `User-Agent` or `clientInfo` naming a provider the
    /// gateway did not see.
    pub mismatches: Vec<crate::Mismatch>,
    /// The request's risk score and its signals (FR-16), once scored.
    pub risk: Option<tunnelward_risk::Assessment>,
    /// The route claim that serves the request, once it is known.
    pub route: Option<String>,
    /// The TLS key exchange group the client negotiated, such as
    /// `X25519MLKEM768`; `None` over plain HTTP.
    pub tls_group: Option<&'static str>,
    /// What the audit log adds on the way through.
    pub(crate) trail: crate::audit::Trail,
}

/// Called at each step of an ingress request. Every method has an empty
/// default; implement the ones you need. Calls happen on the request's own
/// task, so keep them short.
pub trait ProxyObserver: fmt::Debug + Send + Sync {
    /// The request arrived, before any check.
    fn on_request(&self, _info: &RequestInfo) {}

    /// The body is an MCP envelope (a JSON POST that parsed as JSON-RPC
    /// 2.0): the methods and tools it calls, and what the client declares.
    fn on_envelope(&self, _info: &RequestInfo, _envelope: &Envelope) {}

    /// The response headers are ready: from a connector, or from the
    /// gateway itself for a refused request.
    fn on_response(&self, _info: &RequestInfo, _status: StatusCode, _elapsed: Duration) {}

    /// The response body ended or was dropped, after `bytes` bytes.
    fn on_complete(&self, _info: &RequestInfo, _bytes: u64, _elapsed: Duration) {}

    /// The gateway answered with an error instead of a connector's
    /// response, and why.
    fn on_failure(&self, _info: &RequestInfo, _status: StatusCode, _reason: &str) {}

    /// The request's risk score reached the alert threshold, or a canary
    /// fired (FR-16). `info.risk` holds the assessment.
    fn on_alert(&self, _info: &RequestInfo) {}
}
