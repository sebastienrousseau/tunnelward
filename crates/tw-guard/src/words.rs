// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What the guard makes of the texts of a server: digests of its tools,
//! and whether a text may go to an agent.

use serde_json::{Value, json};
use tunnelward_audit::digest;
use tunnelward_mcp::inspect::{Finding, Kind, inspect_result, inspect_value};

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

/// The kinds of finding that keep an answer from an agent: signs that a
/// person cannot see, and orders to the model. A link or encoded text is
/// ordinary in an answer.
fn stops(found: Vec<Finding>) -> Option<Kind> {
    let found = found.into_iter().map(|f| f.kind);
    found
        .into_iter()
        .find(|kind| matches!(kind, Kind::HiddenUnicode | Kind::Instruction))
}

/// Why this answer of a tool may not go to an agent.
pub(crate) fn stops_result(result: &Value) -> Option<Kind> {
    stops(inspect_result(result))
}

/// The same for any other value.
pub(crate) fn stops_value(value: &Value) -> Option<Kind> {
    stops(inspect_value(value))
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
