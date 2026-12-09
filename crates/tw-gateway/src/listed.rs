// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Tool lists filtered by the policy (ADR 0022). On a path the policy
//! names in `filter_lists`, the answer to a request holding a
//! `tools/list` is read whole, within [`tunnelward_mcp::MAX_BODY`], and
//! each listed tool the policy would deny to this caller as a
//! `tools/call` is taken out; one shadow mode would let through stays.
//! The answer keeps its form (a JSON body, or an event stream), its
//! other messages and its cursor. A successful answer the gateway cannot
//! read, or that does not end within the request timeout, is withheld: each `tools/list` request in it gets a JSON-RPC
//! error, `TW-P009`.

use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use serde_json::Value;
use tunnelward_mcp::{EVENT_STREAM, Kind, MAX_BODY};
use tunnelward_policy::{Decision, PolicyEngine};

use crate::RequestInfo;
use crate::policy::{DENIED, call, id_value};

/// The error id of a list the gateway cannot read to filter.
const ID: &str = "TW-P009";

/// A request whose tool lists are filtered: the policy deciding them,
/// and the ids of the request's `tools/list` messages.
pub(crate) struct Listing {
    engine: Arc<dyn PolicyEngine>,
    ids: Vec<Value>,
}

impl Listing {
    /// The listing for a request with `body`, when it asks for a tool
    /// list on a path where `engine` filters them.
    pub(crate) fn of(
        engine: Option<Arc<dyn PolicyEngine>>,
        body: &Bytes,
        info: &RequestInfo,
    ) -> Option<Self> {
        let engine = engine?;
        if !engine.filters_lists(&call(info, "tools/list", None)) {
            return None;
        }
        let envelope = tunnelward_mcp::parse(body).ok()?;
        let ids: Vec<Value> = envelope
            .messages
            .iter()
            .filter(|m| m.kind == Kind::Request && m.method.as_deref() == Some("tools/list"))
            .map(|m| id_value(m.id.as_ref()))
            .collect();
        (!ids.is_empty()).then_some(Self { engine, ids })
    }

    /// `response`, read whole within `limit`, with the tools the caller
    /// may not call taken out of its lists; withheld when it succeeded
    /// and cannot be read. An unsuccessful answer passes unchanged.
    pub(crate) async fn filter<B>(
        &self,
        response: Response<B>,
        info: &RequestInfo,
        limit: std::time::Duration,
    ) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (mut parts, body) = response.into_parts();
        let read = tokio::time::timeout(limit, Limited::new(body, MAX_BODY).collect()).await;
        let read = read
            .ok()
            .and_then(Result::ok)
            .map(http_body_util::Collected::to_bytes);
        let filtered = match read {
            Some(body) if !parts.status.is_success() => Some(body),
            Some(body) if is_stream(&parts.headers) => self.events(&body, info),
            Some(body) => self.json(&body, info),
            None => None,
        };
        let body = filtered.unwrap_or_else(|| {
            parts.status = StatusCode::OK;
            let json = HeaderValue::from_static("application/json");
            parts.headers.insert(CONTENT_TYPE, json);
            self.withheld()
        });
        parts.headers.remove(CONTENT_LENGTH);
        Response::from_parts(parts, Full::new(body))
    }

    /// A JSON body, or one event's data, with its lists filtered.
    fn json(&self, body: &[u8], info: &RequestInfo) -> Option<Bytes> {
        let mut value: Value = serde_json::from_slice(body).ok()?;
        match &mut value {
            Value::Array(all) => all.iter_mut().for_each(|m| self.message(m, info)),
            one => self.message(one, info),
        }
        serde_json::to_vec(&value).ok().map(Bytes::from)
    }

    /// An event stream with the data of each event filtered; `None` if
    /// any event's data is not JSON.
    fn events(&self, body: &[u8], info: &RequestInfo) -> Option<Bytes> {
        let text = std::str::from_utf8(body).ok()?.replace("\r\n", "\n");
        let events: Option<Vec<String>> = text.split("\n\n").map(|e| self.event(e, info)).collect();
        Some(Bytes::from(events?.join("\n\n")))
    }

    /// One event, its data lines joined, filtered and written back as
    /// one; an event without data (a comment, a retry) is kept.
    fn event(&self, event: &str, info: &RequestInfo) -> Option<String> {
        let (data, mut lines): (Vec<&str>, Vec<&str>) =
            event.lines().partition(|l| l.starts_with("data:"));
        if data.is_empty() {
            return Some(event.to_owned());
        }
        let data: Vec<&str> = data
            .iter()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|v| v.strip_prefix(' ').unwrap_or(v))
            .collect();
        let filtered = self.json(data.join("\n").as_bytes(), info)?;
        let filtered = format!("data: {}", std::str::from_utf8(&filtered).ok()?);
        lines.push(&filtered);
        Some(lines.join("\n"))
    }

    /// Takes out of `message`, if it answers one of the request's
    /// `tools/list`, each tool the caller may not call.
    fn message(&self, message: &mut Value, info: &RequestInfo) {
        if !message.get("id").is_some_and(|id| self.ids.contains(id)) {
            return;
        }
        let tools = message.pointer_mut("/result/tools");
        if let Some(tools) = tools.and_then(Value::as_array_mut) {
            tools.retain(|t| {
                t["name"]
                    .as_str()
                    .is_some_and(|name| self.allows(name, info))
            });
        }
    }

    /// Whether the caller may call `tool`: the policy allows it, or
    /// shadow mode would let it through.
    fn allows(&self, tool: &str, info: &RequestInfo) -> bool {
        let call = call(info, "tools/call", Some(tool));
        match self.engine.decide(&call) {
            Decision::Allow { .. } => true,
            Decision::Deny(_) => self.engine.shadowed(&call),
        }
    }

    /// A JSON-RPC error for each `tools/list` request: an array for more
    /// than one.
    fn withheld(&self) -> Bytes {
        let why = "the gateway cannot read the tool list to filter it (ADR 0022)";
        let errors: Vec<Value> = self
            .ids
            .iter()
            .map(|id| {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": DENIED, "message": why, "data": { "tw_error": ID } },
                })
            })
            .collect();
        let body = match errors.as_slice() {
            [one] => one.to_string(),
            _ => Value::Array(errors).to_string(),
        };
        Bytes::from(body)
    }
}

/// Whether `headers` say the answer is an event stream.
fn is_stream(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|t| t.split(';').next())
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(EVENT_STREAM))
}
