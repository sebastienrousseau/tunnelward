// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What the guard makes of the texts of a server: digests of its tools,
//! and whether a text may go to an agent.

use serde_json::{Value, json};
use tunnelward_audit::digest;
use tunnelward_mcp::inspect::{Kind, hidden_or_order};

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

/// Why this value may not go to an agent: a sign that a person cannot see,
/// or an order to the model, in any of its texts. Every text is read to its
/// end, also names, pictures and other data: nothing passes unread. A link
/// or encoded text is ordinary in an answer.
pub(crate) fn stops_value(value: &Value) -> Option<Kind> {
    match value {
        Value::String(text) => hidden_or_order(text),
        Value::Array(items) => items.iter().find_map(stops_value),
        Value::Object(members) => members
            .iter()
            .find_map(|(name, item)| hidden_or_order(name).or_else(|| stops_value(item))),
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

/// The same for the answer of a tool. A model reads its blocks as one text,
/// so an order may not be cut in pieces either.
pub(crate) fn stops_result(result: &Value) -> Option<Kind> {
    let blocks = result.get("content").and_then(Value::as_array);
    let texts = blocks.into_iter().flatten();
    let texts: Vec<_> = texts
        .filter_map(|b| b.get("text").and_then(Value::as_str))
        .collect();
    stops_value(result).or_else(|| hidden_or_order(&texts.join(" ")))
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
