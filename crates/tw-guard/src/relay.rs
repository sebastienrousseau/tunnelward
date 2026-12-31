// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What the guard decides, message by message. It starts nothing and
//! reads nothing: messages go in, and what to do comes out.
//!
//! It knows a few methods and refuses the others. A server gets the calls
//! of tools, never a way to use the agent's model or to question the
//! person in the agent's window. Each message is written anew from what
//! was read, so the agent, the guard and the server see the same one.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::{Map, Value, json};
use tunnelward_audit::ToolEntry;
use tunnelward_mcp::inspect::Kind;

use crate::profile::{Profile, Want};
use crate::words::{
    METHOD, REFUSED, SHAPE, digest_of, error, instructions, stops_result, stops_value,
};

/// The most requests that wait for an answer at one time.
const MAX_OPEN: usize = 64;
/// The most pages of a list that the guard asks for itself.
const MAX_PAGES: u32 = 100;
/// After so many refusals of one tool, the person is not asked again.
const NOES: u32 = 2;
/// The begin of the guard's own ids.
const OWN: &str = "tunnelward-guard-";
/// Where a stateless message says what the agent can do.
const ABLE: &str = "io.modelcontextprotocol/clientCapabilities";
/// Where a stateless message says who the agent is.
const WHO: &str = "io.modelcontextprotocol/clientInfo";

/// The members of a server's answer about itself that go on to the agent.
/// Any other may be an order to the model that no person has seen.
const ABOUT: &[&str] = &[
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
const LIST: &[&str] = &["cacheScope", "nextCursor", "resultType", "tools", "ttlMs"];

/// What the person answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// This call.
    Once,
    /// This tool, until the agent ends.
    Session,
    /// No.
    No,
    /// There was no answer.
    Nothing,
}

/// A question for the person.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Question {
    /// Which one: an answer names it.
    pub(crate) serial: u64,
    /// The agent, as it calls itself.
    pub(crate) agent: String,
    /// The tool.
    pub(crate) tool: String,
    /// What the agent gives it.
    pub(crate) arguments: Value,
}

/// What to do next.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Out {
    /// Send this to the server.
    Server(Value),
    /// Send this to the agent.
    Agent(Value),
    /// Ask the person.
    Ask(Question),
    /// The question on the screen is no longer needed.
    Dismiss,
    /// Write this down.
    Note(Box<ToolEntry>),
}

/// A call of a tool.
#[derive(Debug, Clone)]
struct Call {
    id: Value,
    tool: String,
    message: Value,
}

/// What an open request was.
#[derive(Debug, Clone)]
enum Open {
    /// The server names itself.
    Identity,
    /// The server lists its tools.
    Tools,
    /// A tool was called.
    Call(Box<Call>),
    /// Anything else.
    Other,
}

/// How far the guard's own list is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listing {
    None,
    /// This many pages were asked for.
    Asked(u32),
    Done,
}

/// The state between one agent and one server.
#[derive(Debug)]
pub(crate) struct Relay {
    profile: Profile,
    agent: String,
    open: BTreeMap<String, Open>,
    /// Tools that are as the person allowed them, by the server's last list.
    same: BTreeSet<String>,
    /// Tools that the server changed or added.
    changed: BTreeSet<String>,
    listing: Listing,
    /// Calls that wait for the guard's own list.
    unlisted: Vec<Call>,
    /// Calls that wait for the person. The first one is on the screen.
    waiting: VecDeque<Call>,
    /// Tools that the person allowed until the agent ends.
    session: BTreeSet<String>,
    noes: BTreeMap<String, u32>,
    serial: u64,
    out: Vec<Out>,
}

impl Relay {
    /// A guard that holds to `profile`.
    pub(crate) fn new(profile: Profile) -> Self {
        Self {
            profile,
            agent: "An agent".to_owned(),
            open: BTreeMap::new(),
            same: BTreeSet::new(),
            changed: BTreeSet::new(),
            listing: Listing::None,
            unlisted: Vec::new(),
            waiting: VecDeque::new(),
            session: BTreeSet::new(),
            noes: BTreeMap::new(),
            serial: 0,
            out: Vec::new(),
        }
    }

    /// Holds to `profile` from now on.
    pub(crate) fn hold_to(&mut self, profile: Profile) {
        if self.profile.tools != profile.tools {
            self.forget_list();
        }
        self.profile = profile;
    }

    /// Whether something still waits, for the server or for the person.
    pub(crate) fn is_busy(&self) -> bool {
        !(self.open.is_empty() && self.waiting.is_empty() && self.unlisted.is_empty())
    }

    /// The agent sent `message`.
    pub(crate) fn agent_said(&mut self, message: Value) -> Vec<Out> {
        match (method(&message), message.get("id").cloned()) {
            // No request of the server reached the agent, so an answer to
            // one is of no use.
            (None, _) if message.is_object() => {}
            (None, _) => self.refuse(&Value::Null, SHAPE, "one JSON object on each line"),
            (Some(method), None) => self.notice(&method, message),
            (Some(method), Some(id)) => self.request(&method, id, message),
        }
        std::mem::take(&mut self.out)
    }

    /// The server sent `message`.
    pub(crate) fn server_said(&mut self, message: Value) -> Vec<Out> {
        match (method(&message), message.get("id").cloned()) {
            (Some(method), Some(id)) => {
                let answer = if method == "ping" {
                    json!({"jsonrpc": "2.0", "id": id, "result": {}})
                } else {
                    error(&id, METHOD, "this agent takes no requests")
                };
                self.out.push(Out::Server(answer));
            }
            (Some(method), None) => self.news(&method, message),
            (None, Some(id)) => self.answer(&id, message),
            (None, None) => {}
        }
        std::mem::take(&mut self.out)
    }

    /// The person answered the question `serial`.
    pub(crate) fn answered(&mut self, serial: u64, answer: Answer) -> Vec<Out> {
        if serial != self.serial {
            return Vec::new();
        }
        if let Some(call) = self.waiting.pop_front() {
            match answer {
                Answer::Once => self.confirm(call, "once"),
                Answer::Session => {
                    self.session.insert(call.tool.clone());
                    self.confirm(call, "session");
                }
                Answer::No => {
                    *self.noes.entry(call.tool.clone()).or_default() += 1;
                    self.stop(&call, "no", "the person said no. Do not ask for this again");
                }
                Answer::Nothing => self.stop(&call, "unanswered", "the person did not answer"),
            }
            self.go_on();
        }
        std::mem::take(&mut self.out)
    }

    fn request(&mut self, method: &str, id: Value, mut message: Value) {
        let key = written(&id);
        if !(id.is_string() || id.is_number()) || key.contains(OWN) || self.is_known(&key) {
            return self.refuse(&Value::Null, SHAPE, "each request needs an id of its own");
        }
        if self.open.len() + self.waiting.len() + self.unlisted.len() >= MAX_OPEN {
            return self.refuse(&id, REFUSED, "too many requests wait for an answer");
        }
        self.meet(method, &mut message);
        let open = match method {
            "initialize" | "server/discover" => Open::Identity,
            "tools/list" => Open::Tools,
            "ping" => Open::Other,
            "tools/call" => return self.call(id, message),
            _ => return self.refuse(&id, METHOD, "the guard passes on tools only"),
        };
        self.open.insert(key, open);
        self.out.push(Out::Server(message));
    }

    /// Whether a request with this id waits for its answer.
    fn is_known(&self, key: &str) -> bool {
        let waits = |call: &Call| written(&call.id) == key;
        self.open.contains_key(key)
            || self.waiting.iter().any(waits)
            || self.unlisted.iter().any(waits)
    }

    /// Learn the agent's name, and tell the server that the agent can do
    /// nothing for it.
    fn meet(&mut self, method: &str, message: &mut Value) {
        let Some(params) = message.get_mut("params").and_then(Value::as_object_mut) else {
            return;
        };
        let mut info = None;
        if method == "initialize" {
            params.insert("capabilities".to_owned(), json!({}));
            info = params.get("clientInfo").cloned();
        } else if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut)
            && meta.contains_key(ABLE)
        {
            meta.insert(ABLE.to_owned(), json!({}));
            info = meta.get(WHO).cloned();
        }
        let name = info
            .as_ref()
            .and_then(|i| i.get("name"))
            .and_then(Value::as_str);
        if let Some(name) = name.map(readable).filter(|n| !n.is_empty()) {
            self.agent = name;
        }
    }

    fn notice(&mut self, method: &str, message: Value) {
        match method {
            "notifications/initialized" => self.out.push(Out::Server(message)),
            "notifications/cancelled" => self.cancel(message),
            _ => {}
        }
    }

    /// The agent takes back a request.
    fn cancel(&mut self, message: Value) {
        let Some(id) = message.pointer("/params/requestId").cloned() else {
            return;
        };
        if self.open.contains_key(&id.to_string()) {
            return self.out.push(Out::Server(message));
        }
        self.unlisted.retain(|call| call.id != id);
        let on_screen = self.waiting.front().is_some_and(|call| call.id == id);
        self.waiting.retain(|call| call.id != id);
        if on_screen {
            // An answer that is on its way belongs to no question now.
            self.serial += 1;
            self.out.push(Out::Dismiss);
            self.go_on();
        }
    }

    fn call(&mut self, id: Value, message: Value) {
        let tool = message.pointer("/params/name").and_then(Value::as_str);
        let Some(tool) = tool.map(str::to_owned) else {
            return self.refuse(&id, SHAPE, "a call names its tool");
        };
        self.judge(Call { id, tool, message });
    }

    /// What becomes of a call, before the person is asked.
    fn judge(&mut self, call: Call) {
        let want = self.profile.tools.get(&call.tool).map(|t| t.want);
        let noes = self.noes.get(&call.tool).copied().unwrap_or(0);
        if matches!(want, None | Some(Want::Refuse)) {
            return self.stop(&call, "refused", "the person has not allowed this tool");
        }
        if self.changed.contains(&call.tool) {
            return self.stop(
                &call,
                "changed",
                "this tool is not the one that the person allowed",
            );
        }
        if !self.same.contains(&call.tool) {
            return self.check_first(call);
        }
        if want == Some(Want::Allow) {
            return self.pass(call, "allowed");
        }
        if self.session.contains(&call.tool) {
            return self.pass(call, "session");
        }
        if noes >= NOES {
            return self.stop(
                &call,
                "no",
                "the person said no to this tool. Do not ask again",
            );
        }
        self.waiting.push_back(call);
        if self.waiting.len() == 1 {
            self.ask();
        }
    }

    /// The server has not listed this tool in this session: ask it before
    /// the call goes on.
    fn check_first(&mut self, call: Call) {
        match self.listing {
            Listing::Done => self.stop(&call, "changed", "the server has no such tool now"),
            Listing::Asked(_) => self.unlisted.push(call),
            Listing::None => {
                let meta = call.message.pointer("/params/_meta").cloned();
                self.unlisted.push(call);
                self.ask_list(1, None, meta);
            }
        }
    }

    fn ask_list(&mut self, page: u32, cursor: Option<Value>, meta: Option<Value>) {
        self.listing = Listing::Asked(page);
        let mut params = Map::new();
        if let Some(Value::Object(mut meta)) = meta {
            meta.remove("progressToken");
            params.insert("_meta".to_owned(), meta.into());
        }
        if let Some(cursor) = cursor {
            params.insert("cursor".to_owned(), cursor);
        }
        let id = format!("{OWN}{page}");
        let message = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params});
        self.out.push(Out::Server(message));
    }

    /// The next waiting call that still needs the person is shown.
    fn go_on(&mut self) {
        while let Some(tool) = self.waiting.front().map(|c| c.tool.clone()) {
            if !self.session.contains(&tool) && self.noes.get(&tool).is_none_or(|n| *n < NOES) {
                return self.ask();
            }
            if let Some(call) = self.waiting.pop_front() {
                self.judge_again(call);
            }
        }
    }

    /// An earlier answer decides this call too.
    fn judge_again(&mut self, call: Call) {
        if self.session.contains(&call.tool) {
            self.confirm(call, "session");
        } else {
            self.stop(
                &call,
                "no",
                "the person said no to this tool. Do not ask again",
            );
        }
    }

    fn ask(&mut self) {
        let Some(call) = self.waiting.front() else {
            return;
        };
        self.serial += 1;
        let arguments = call.message.pointer("/params/arguments").cloned();
        self.out.push(Out::Ask(Question {
            serial: self.serial,
            agent: self.agent.clone(),
            tool: call.tool.clone(),
            arguments: arguments.unwrap_or_else(|| json!({})),
        }));
    }

    /// Passes a call that the person said yes to, unless the tool was
    /// taken back or changed while the question was open.
    fn confirm(&mut self, call: Call, why: &str) {
        let want = self.profile.tools.get(&call.tool).map(|t| t.want);
        let stands = !matches!(want, None | Some(Want::Refuse));
        if stands && self.same.contains(&call.tool) {
            return self.pass(call, why);
        }
        self.judge(call);
    }

    fn pass(&mut self, call: Call, why: &str) {
        self.note(&call, "passed", why);
        self.out.push(Out::Server(call.message.clone()));
        self.open
            .insert(call.id.to_string(), Open::Call(Box::new(call)));
    }

    fn stop(&mut self, call: &Call, why: &str, told: &str) {
        self.note(call, "refused", why);
        self.refuse(&call.id, REFUSED, told);
    }

    fn refuse(&mut self, id: &Value, code: i64, told: &str) {
        self.out.push(Out::Agent(error(id, code, told)));
    }

    fn note(&mut self, call: &Call, decision: &str, why: &str) {
        let arguments = call
            .message
            .pointer("/params/arguments")
            .unwrap_or(&Value::Null);
        let entry = ToolEntry::new(&self.agent, &call.tool, digest_of(arguments), decision, why);
        self.out.push(Out::Note(Box::new(entry)));
    }

    fn news(&mut self, method: &str, message: Value) {
        if method == "notifications/tools/list_changed" {
            self.forget_list();
            return self
                .out
                .push(Out::Agent(json!({"jsonrpc": "2.0", "method": method})));
        }
        if method == "notifications/progress" && stops_value(&message).is_none() {
            self.out.push(Out::Agent(message));
        }
    }

    fn forget_list(&mut self) {
        self.same.clear();
        self.changed.clear();
        if self.listing == Listing::Done {
            self.listing = Listing::None;
        }
    }

    fn answer(&mut self, id: &Value, mut message: Value) {
        if let Listing::Asked(page) = self.listing
            && *id == Value::String(format!("{OWN}{page}"))
        {
            return self.own_list(page, &message);
        }
        let Some(open) = self.open.remove(&id.to_string()) else {
            return;
        };
        if let Some(fault) = message.get("error") {
            return self.failed(id, &open, fault);
        }
        let Some(result) = message.get_mut("result").map(Value::take) else {
            return self.refuse(id, REFUSED, "the server sent no answer");
        };
        self.finished(id, &open, result);
    }

    /// The server answered with an error. Its words reach the model too.
    fn failed(&mut self, id: &Value, open: &Open, fault: &Value) {
        if let Some(kind) = stops_value(fault) {
            return self.withhold(id, open, kind.as_str());
        }
        let known = json!({"jsonrpc": "2.0", "id": id, "error": fault});
        self.out.push(Out::Agent(known));
    }

    fn finished(&mut self, id: &Value, open: &Open, mut result: Value) {
        // An answer that is not complete asks the agent for something.
        let kind = result.get("resultType").and_then(Value::as_str);
        if kind.is_some_and(|k| k != "complete") {
            return self.withhold(id, open, "asks");
        }
        match open {
            Open::Call(_) => {
                if let Some(kind) = stops_result(&result) {
                    return self.withhold(id, open, kind.as_str());
                }
            }
            Open::Identity => self.introduce(&mut result),
            Open::Tools => {
                keep_only(&mut result, LIST);
                self.sift(&mut result);
            }
            Open::Other => result = json!({}),
        }
        // The person saw the instructions and the tools that are left. The
        // rest is new to them.
        let seen = match open {
            Open::Identity => "instructions",
            _ => "tools",
        };
        if !matches!(open, Open::Call(_))
            && let Some(kind) = stops_beside(&result, seen)
        {
            return self.withhold(id, open, kind.as_str());
        }
        self.out.push(Out::Agent(
            json!({"jsonrpc": "2.0", "id": id, "result": result}),
        ));
    }

    fn withhold(&mut self, id: &Value, open: &Open, why: &str) {
        if let Open::Call(call) = open {
            self.note(call, "withheld", why);
        }
        let told = "the guard kept this answer back: it holds text that a person cannot see, orders to you, or a request";
        self.refuse(id, REFUSED, told);
    }

    /// Of what a server says about itself, only its tools and the words
    /// that the person has seen go on.
    fn introduce(&mut self, result: &mut Value) {
        let told = instructions(result);
        keep_only(result, ABOUT);
        if let Some(info) = result.get_mut("serverInfo") {
            keep_only(info, &["name", "title", "version"]);
        }
        let Some(members) = result.as_object_mut() else {
            return;
        };
        if told != self.profile.instructions {
            members.remove("instructions");
        }
        let tools = members.get("capabilities").and_then(|c| c.get("tools"));
        let able = tools.map_or_else(
            || json!({}),
            |tools| {
                let told = tools.get("listChanged").and_then(Value::as_bool);
                told.map_or_else(
                    || json!({"tools": {}}),
                    |t| json!({"tools": {"listChanged": t}}),
                )
            },
        );
        members.insert("capabilities".to_owned(), able);
    }

    /// Keep the tools that the person allowed, as they were then.
    fn sift(&mut self, result: &mut Value) {
        let Some(tools) = result.get_mut("tools") else {
            return;
        };
        let Value::Array(tools) = tools else {
            *tools = json!([]);
            return;
        };
        for tool in std::mem::take(tools) {
            if self.is_allowed(&tool) {
                tools.push(tool);
            }
        }
    }

    /// Whether the agent may see this tool. What it finds is remembered.
    fn is_allowed(&mut self, tool: &Value) -> bool {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            return false;
        };
        let known = self.profile.tools.get(name);
        if known.is_some_and(|k| k.digest == digest_of(tool)) && !self.changed.contains(name) {
            self.same.insert(name.to_owned());
            return known.is_some_and(|k| k.want != Want::Refuse);
        }
        self.same.remove(name);
        if self.changed.insert(name.to_owned()) {
            let entry = ToolEntry::new(&self.agent, name, digest_of(tool), "refused", "changed");
            self.out.push(Out::Note(Box::new(entry)));
        }
        false
    }

    /// A page of the list that the guard asked for itself.
    fn own_list(&mut self, page: u32, message: &Value) {
        let mut result = message.get("result").cloned().unwrap_or(Value::Null);
        self.sift(&mut result);
        let next = result.get("nextCursor").filter(|c| c.is_string()).cloned();
        if next.is_some() && page < MAX_PAGES {
            let meta = self
                .unlisted
                .first()
                .and_then(|c| c.message.pointer("/params/_meta"));
            let meta = meta.cloned();
            return self.ask_list(page + 1, next, meta);
        }
        self.listing = Listing::Done;
        for call in std::mem::take(&mut self.unlisted) {
            self.judge(call);
        }
    }
}

/// Leaves these members of an object, and nothing of any other value.
fn keep_only(value: &mut Value, known: &[&str]) {
    match value.as_object_mut() {
        Some(members) => members.retain(|name, _| known.contains(&name.as_str())),
        None => *value = json!({}),
    }
}

/// Why this answer may not go to an agent, without its member `seen`.
fn stops_beside(result: &Value, seen: &str) -> Option<Kind> {
    let mut rest = result.clone();
    rest.as_object_mut()?.remove(seen);
    stops_value(&rest)
}

/// An id as text. `1` and `"1"` are two ids.
fn written(id: &Value) -> String {
    id.to_string()
}

fn method(message: &Value) -> Option<String> {
    message
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned)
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
#[path = "relay_tests.rs"]
mod tests;
