// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! MCP 2026-07-28's mirrored headers (`Mcp-Method`, `Mcp-Name`) held to
//! the body (TW-I015). The gateway's policy, risk score and audit read
//! the body; a router or server behind it may act on the headers. A
//! request whose two disagree is refused before anything reads it, so
//! what was judged is what runs.

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::Full;
use tunnelward_mcp::headers::{
    HeaderMismatch, METHOD_HEADER, Mirrored, NAME_HEADER, VERSION_HEADER,
};
use tunnelward_mcp::{Envelope, Kind};

use crate::refusal::Refusal;

/// The error id of a request whose headers do not mirror its body.
const ID: &str = "TW-I015";
/// MCP's `HeaderMismatch` JSON-RPC error code.
const HEADER_MISMATCH: i64 = -32020;

/// Refuses a JSON-RPC POST whose mirrored headers disagree with its
/// body. Anything else (no JSON, not JSON-RPC) is left to the policy.
pub(crate) fn check(request: &Request<Full<Bytes>>, body: &Bytes) -> Result<(), Refusal> {
    let headers = request.headers();
    let json = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(tunnelward_mcp::is_json);
    if request.method() != Method::POST || !json {
        return Ok(());
    }
    let Ok(envelope) = tunnelward_mcp::parse(body) else {
        return Ok(());
    };
    let mirrored = Mirrored::new(
        text(headers, VERSION_HEADER)?,
        text(headers, METHOD_HEADER)?,
        text(headers, NAME_HEADER)?,
    );
    tunnelward_mcp::headers::check(mirrored, &envelope).map_err(|m| refusal(&envelope, m))
}

/// A header's value; one that is not visible ASCII cannot mirror anything.
fn text<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>, Refusal> {
    headers
        .get(name)
        .map(|v| {
            v.to_str()
                .map_err(|_| plain(HeaderMismatch::Undecodable(name)))
        })
        .transpose()
}

fn reason(mismatch: HeaderMismatch) -> String {
    match mismatch {
        HeaderMismatch::Missing(name) => format!("{name} is required by the MCP revision sent"),
        HeaderMismatch::Differs(name) => format!("{name} does not match the request body"),
        HeaderMismatch::Undecodable(name) => format!("{name} is not a valid header value"),
        _ => "MCP headers do not match the request body".to_owned(),
    }
}

fn plain(mismatch: HeaderMismatch) -> Refusal {
    Refusal::new(ID, StatusCode::BAD_REQUEST, reason(mismatch))
}

/// 400 with MCP's `HeaderMismatch` error, so a client that speaks both
/// revisions knows it reached a current server rather than an old one.
fn refusal(envelope: &Envelope, mismatch: HeaderMismatch) -> Refusal {
    let why = reason(mismatch);
    let id = match envelope.messages.as_slice() {
        [m] if m.kind == Kind::Request => crate::policy::id_value(m.id.as_ref()),
        _ => serde_json::Value::Null,
    };
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": HEADER_MISMATCH, "message": why },
    });
    Refusal {
        json: Some(Bytes::from(body.to_string())),
        ..plain(mismatch)
    }
}
