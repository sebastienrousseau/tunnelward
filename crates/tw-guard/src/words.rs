// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What the guard makes of the texts of a server: digests of its tools,
//! and whether a text may go to an agent.

use serde_json::{Value, json};
use tunnelward_audit::digest;
use tunnelward_mcp::inspect::{Kind, MAX_TEXT, hidden_or_order};

/// JSON-RPC: the text is no JSON.
pub(crate) const PARSE: i64 = -32700;
/// JSON-RPC: the message has the wrong shape.
pub(crate) const SHAPE: i64 = -32600;
/// JSON-RPC: there is no such method.
pub(crate) const METHOD: i64 = -32601;
/// The guard refuses, in the range that JSON-RPC leaves to servers.
pub(crate) const REFUSED: i64 = -32001;

/// The digest of a value: its keys sorted, no whitespace. `serde_json`
/// keeps a map in the order of its keys.
pub(crate) fn digest_of(value: &Value) -> String {
    digest(value.to_string().as_bytes())
}

/// Why this value, which a server says about itself, may not go to an
/// agent: a sign that a person cannot see, or an order to the model, in any
/// of its texts. It is held to the same check as a tool's definition; the
/// answers of tools have one of their own.
pub(crate) fn stops_value(value: &Value) -> Option<Kind> {
    match value {
        // Nobody reads so much of what a server says about itself.
        Value::String(text) if text.len() > MAX_TEXT => Some(Kind::Unreadable),
        Value::String(text) => hidden_or_order(text),
        Value::Array(items) => items.iter().find_map(stops_value),
        Value::Object(members) => members
            .iter()
            .find_map(|(name, item)| hidden_or_order(name).or_else(|| stops_value(item))),
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

/// An error for the agent, or for the server.
pub(crate) fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// The server's own words for every agent, in an answer that names it.
pub(crate) fn instructions(result: &Value) -> Option<String> {
    let text = result.get("instructions")?;
    (text != "").then(|| digest_of(text))
}
