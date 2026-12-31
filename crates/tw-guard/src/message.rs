// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Messages, written anew from the members that the guard knows. What an
//! agent sends beside the arguments of a call, the person does not see:
//! so it does not reach the server either. What a server sends beside the
//! known members does not reach the agent.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

/// The longest id or token, in bytes: one may be written by a program, but
/// is no place for a text.
const MAX_SIGN: usize = 64;
/// Where a stateless message says what the agent can do.
const ABLE: &str = "io.modelcontextprotocol/clientCapabilities";
/// Where a stateless message says who the agent is.
const WHO: &str = "io.modelcontextprotocol/clientInfo";
/// Where a stateless message says which protocol it speaks.
const SPOKEN: &str = "io.modelcontextprotocol/protocolVersion";

/// The members of a server's answer about itself that go on to the agent.
/// Any other may be an order to the model that no person has seen.
pub(crate) const ABOUT: &[&str] = &[
    "cacheScope",
    "capabilities",
    "instructions",
    "protocolVersion",
    "resultType",
    "serverInfo",
    "supportedVersions",
    "ttlMs",
];
/// The same for a list of tools.
pub(crate) const LIST: &[&str] = &["cacheScope", "nextCursor", "resultType", "tools", "ttlMs"];
/// The same for the news of how far a call is.
pub(crate) const PROGRESS: &[&str] = &["message", "progress", "progressToken", "total"];

/// Whether `value` can be an id or a token.
pub(crate) fn is_sign(value: &Value) -> bool {
    value.is_number() || value.as_str().is_some_and(|s| s.len() <= MAX_SIGN)
}

/// The method that a message names.
pub(crate) fn method(message: &Value) -> Option<String> {
    let named = message.get("method").and_then(Value::as_str);
    named.map(str::to_owned)
}

/// The request `method` as the server gets it. A page of a list is asked
/// for only with a mark that the server gave, one of `marks`.
pub(crate) fn request(
    method: &str,
    id: &Value,
    params: Option<&Value>,
    marks: &BTreeSet<String>,
) -> Value {
    let mut known = match method {
        "initialize" => hello(params),
        "tools/list" => page(params, marks),
        "tools/call" => pick(params, &["name", "arguments"]),
        _ => Map::new(),
    };
    let about = params.and_then(|p| p.get("_meta"));
    keep(&mut known, "_meta", about.and_then(meta));
    let mut message = json!({"jsonrpc": "2.0", "id": id, "method": method});
    if !known.is_empty() {
        message["params"] = known.into();
    }
    message
}

/// How an agent begins. It can do nothing for a server.
fn hello(params: Option<&Value>) -> Map<String, Value> {
    let mut known = Map::new();
    let given = |name: &str| params.and_then(|p| p.get(name));
    known.insert("capabilities".to_owned(), json!({}));
    keep(&mut known, "clientInfo", given("clientInfo").map(who));
    let spoken = given("protocolVersion").and_then(word);
    keep(&mut known, "protocolVersion", spoken);
    known
}

/// Which page of a list it is.
fn page(params: Option<&Value>, marks: &BTreeSet<String>) -> Map<String, Value> {
    let mut known = pick(params, &["cursor"]);
    known.retain(|_, mark| mark.as_str().is_some_and(|m| marks.contains(m)));
    known
}

fn pick(params: Option<&Value>, names: &[&str]) -> Map<String, Value> {
    let mut known = Map::new();
    for name in names {
        keep(&mut known, name, params.and_then(|p| p.get(name)).cloned());
    }
    known
}

fn keep(known: &mut Map<String, Value>, name: &str, value: Option<Value>) {
    if let Some(value) = value {
        known.insert(name.to_owned(), value);
    }
}

/// A short word, such as a name or a version.
fn word(value: &Value) -> Option<Value> {
    value.as_str().map(|w| readable(w).into())
}

/// Who the agent is, in short words.
fn who(info: &Value) -> Value {
    let mut known = Map::new();
    for name in ["name", "title", "version"] {
        keep(&mut known, name, info.get(name).and_then(word));
    }
    known.into()
}

/// What a message says about itself. An agent can do nothing for a server.
fn meta(given: &Value) -> Option<Value> {
    let mut known = Map::new();
    keep(&mut known, ABLE, given.get(ABLE).map(|_| json!({})));
    keep(&mut known, WHO, given.get(WHO).map(who));
    keep(&mut known, SPOKEN, given.get(SPOKEN).and_then(word));
    let token = given.get("progressToken").filter(|t| is_sign(t));
    keep(&mut known, "progressToken", token.cloned());
    (!known.is_empty()).then(|| known.into())
}

/// The name that an agent gives itself in `message`, a request that
/// [`request`] wrote.
pub(crate) fn agent(message: &Value) -> Option<String> {
    let params = message.get("params")?;
    let info = params
        .get("clientInfo")
        .or_else(|| params.get("_meta")?.get(WHO))?;
    let name = info.get("name")?.as_str()?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// Leaves these members of an object, and nothing of any other value.
pub(crate) fn keep_only(value: &mut Value, known: &[&str]) {
    match value.as_object_mut() {
        Some(members) => members.retain(|name, _| known.contains(&name.as_str())),
        None => *value = json!({}),
    }
}

/// A name on one line, not too long, without signs that turn or hide the
/// letters beside them.
pub(crate) fn readable(name: &str) -> String {
    let hides = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    let kept: String = name.chars().filter(|c| !hides(*c)).take(40).collect();
    kept.trim().to_owned()
}

#[cfg(test)]
#[path = "message_tests.rs"]
mod tests;
