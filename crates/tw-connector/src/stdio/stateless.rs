// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Which process serves a POST: the session it names, a new session for
//! an `initialize`, or, for MCP 2026-07-28's stateless requests, a
//! process of its own that ends with the request.

use std::sync::Arc;

use http::{Request, StatusCode};
use serde_json::Value;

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

/// The process that serves a POST, and the guard that ends it when it
/// is a stateless request's own.
pub(super) type Serving<'a> = (String, Arc<Session>, Option<OneOff<'a>>);

impl StdioBridge {
    /// The process for a POST: `named`, else a new one for an
    /// `initialize` or a `stateless` request.
    pub(super) fn serving(
        &self,
        named: Option<(String, Arc<Session>)>,
        stateless: bool,
        messages: &[Value],
    ) -> Result<Serving<'_>, Refused> {
        if let Some((id, session)) = named {
            return Ok((id, session, None));
        }
        if !stateless && !is_initialize(messages) {
            return Err(refused(StatusCode::BAD_REQUEST, "missing Mcp-Session-Id"));
        }
        let (id, session) = self.open()?;
        let one_off = stateless.then(|| OneOff {
            bridge: self,
            id: id.clone(),
        });
        Ok((id, session, one_off))
    }
}
