// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Which process serves a POST: the session it names, a new session for
//! an `initialize`, or, for MCP 2026-07-28's stateless requests, a
//! process of its own that ends with the request.

use std::sync::Arc;

use http::{Request, Response, StatusCode};
use serde_json::{Value, json};

use super::StdioBody;

use super::session::Session;
use super::{Refused, StdioBridge, is_initialize, refused};

/// A stateless request's process: forgotten and ended when the request
/// is, answered or not.
pub(super) struct OneOff<'a> {
    bridge: &'a StdioBridge,
    id: String,
}

impl Drop for OneOff<'_> {
    fn drop(&mut self) {
        if let Some(session) = self.bridge.table().remove(&self.id) {
            session.end();
        }
    }
}

/// Whether `request` states a revision with no sessions (2026-07-28 on).
pub(super) fn is_stateless<B>(request: &Request<B>) -> bool {
    let version = request
        .headers()
        .get(tunnelward_mcp::headers::VERSION_HEADER)
        .and_then(|v| v.to_str().ok());
    tunnelward_mcp::headers::is_stateless(version)
}

/// The `_meta` keys every stateless request must carry.
const REQUIRED_META: [&str; 2] = [
    "io.modelcontextprotocol/protocolVersion",
    "io.modelcontextprotocol/clientCapabilities",
];

/// The answer to a stateless request that lacks a required `_meta` key:
/// malformed, so 400 with -32602 as the HTTP binding asks, before any
/// process is started. `None` when every request carries them.
pub(super) fn malformed(messages: &[Value]) -> Option<Response<StdioBody>> {
    let bad = messages.iter().find(|m| {
        super::is_request(m)
            && REQUIRED_META
                .iter()
                .any(|k| m["params"]["_meta"].get(k).is_none())
    })?;
    let error = json!({
        "jsonrpc": "2.0",
        "id": bad["id"],
        "error": { "code": -32602, "message": "the request lacks the _meta its revision requires" },
    });
    let mut response = super::json(&error);
    *response.status_mut() = StatusCode::BAD_REQUEST;
    Some(response)
}

/// The process that serves a POST, and the guard that ends it when it
/// is a stateless request's own.
/// Whether an `initialize` opened a session the client names later.
pub(super) type Serving<'a> = (String, Arc<Session>, Option<OneOff<'a>>, bool);

impl StdioBridge {
    /// The process for a POST: `named`, else a new one for an
    /// `initialize` or a well-formed `stateless` request; or the answer
    /// that refuses it.
    pub(super) fn serving(
        &self,
        named: Option<(String, Arc<Session>)>,
        stateless: bool,
        messages: &[Value],
    ) -> Result<Serving<'_>, Response<StdioBody>> {
        if let Some((id, session)) = named {
            return Ok((id, session, None, false));
        }
        if let Some(refusal) = stateless.then(|| malformed(messages)).flatten() {
            return Err(refusal);
        }
        let (id, session) = self
            .opened(stateless, messages)
            .map_err(|(status, reason)| super::answer(status, &reason))?;
        let one_off = stateless.then(|| OneOff {
            bridge: self,
            id: id.clone(),
        });
        Ok((id, session, one_off, !stateless))
    }

    /// A new process, for an `initialize` or a stateless request.
    fn opened(
        &self,
        stateless: bool,
        messages: &[Value],
    ) -> Result<(String, Arc<Session>), Refused> {
        if !stateless && !is_initialize(messages) {
            return Err(refused(StatusCode::BAD_REQUEST, "missing Mcp-Session-Id"));
        }
        self.open()
    }
}
