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

use crate::message::{self, is_sign, method};
use crate::profile::{Profile, Want};
use crate::words::{METHOD, REFUSED, SHAPE, digest_of, error};

mod answers;

/// The most requests that wait for an answer at one time.
const MAX_OPEN: usize = 64;
/// The most pages of a list that the guard asks for itself.
const MAX_PAGES: u32 = 100;
/// The most ids of requests that were taken back and still have no answer.
const MAX_DROPPED: usize = 1000;
/// A tool that has cost the person so much is not asked about again. A no
/// counts twice, a question without an answer once.
const NOES: u32 = 4;
/// What an agent hears then.
const NO_MORE: &str = "the person said no to this tool, or did not answer. Do not ask again";
/// The begin of the guard's own ids.
const OWN: &str = "tunnelward-guard-";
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
    /// Who called, as it named itself then.
    agent: String,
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
    /// This many pages were asked for, also of a list that began again.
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
    /// The marks of further pages that the server gave the agent.
    marks: BTreeSet<String>,
    /// Ids that were taken back. A late answer must find no new request.
    dropped: VecDeque<String>,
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
            marks: BTreeSet::new(),
            dropped: VecDeque::new(),
            serial: 0,
            out: Vec::new(),
        }
    }

    /// Holds to `profile` from now on. What the person said about a tool
    /// ends when its entry changes.
    pub(crate) fn hold_to(&mut self, profile: Profile) -> Vec<Out> {
        let old = &self.profile.tools;
        let stays = |name: &String| old.get(name) == profile.tools.get(name);
        self.session.retain(|name| stays(name));
        self.noes.retain(|name, _| stays(name));
        let digests = |p: &Profile| -> BTreeSet<(String, String)> {
            let tools = p.tools.iter();
            tools
                .map(|(name, t)| (name.clone(), t.digest.clone()))
                .collect()
        };
        let (was, is) = (digests(&self.profile), digests(&profile));
        self.profile = profile;
        // Another tool under an old name has to be compared again. What the
        // person wants of a tool is asked at each call.
        let other: Vec<_> = was
            .symmetric_difference(&is)
            .map(|(name, _)| name)
            .collect();
        if !other.is_empty() {
            self.same.retain(|name| !other.contains(&name));
            self.changed.retain(|name| !other.contains(&name));
            self.list_again();
        }
        std::mem::take(&mut self.out)
    }

    /// Whether something still waits, for the server or for the person.
    pub(crate) fn is_busy(&self) -> bool {
        !(self.open.is_empty() && self.waiting.is_empty() && self.unlisted.is_empty())
    }

    /// The agent sent `message`.
    pub(crate) fn agent_said(&mut self, message: &Value) -> Vec<Out> {
        match (method(message), message.get("id").cloned()) {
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
                    *self.noes.entry(call.tool.clone()).or_default() += 2;
                    self.stop(&call, "no", "the person said no. Do not ask for this again");
                }
                Answer::Nothing => {
                    *self.noes.entry(call.tool.clone()).or_default() += 1;
                    self.stop(&call, "unanswered", "the person did not answer");
                }
            }
            self.go_on();
        }
        std::mem::take(&mut self.out)
    }

    fn request(&mut self, method: &str, id: Value, message: &Value) {
        let key = written(&id);
        if !self.is_new(&id, &key) {
            let told = "each request needs a short id of its own";
            return self.refuse(&Value::Null, SHAPE, told);
        }
        if self.open.len() + self.waiting.len() + self.unlisted.len() >= MAX_OPEN {
            return self.refuse(&id, REFUSED, "too many requests wait for an answer");
        }
        let open = match method {
            "initialize" | "server/discover" => Open::Identity,
            "tools/list" => Open::Tools,
            "ping" | "tools/call" => Open::Other,
            _ => return self.refuse(&id, METHOD, "the guard passes on tools only"),
        };
        let message = message::request(method, &id, message.get("params"), &self.marks);
        if let Some(name) = message::agent(&message) {
            self.agent = name;
        }
        if method == "tools/call" {
            return self.call(id, message);
        }
        self.open.insert(key, open);
        self.out.push(Out::Server(message));
    }

    /// Whether an agent may use this id for a request.
    fn is_new(&self, id: &Value, key: &str) -> bool {
        is_sign(id) && !key.contains(OWN) && !self.is_known(key)
    }

    /// Whether a request with this id waits for its answer.
    fn is_known(&self, key: &str) -> bool {
        let waits = |call: &Call| written(&call.id) == key;
        self.open.contains_key(key)
            || self.dropped.iter().any(|each| each == key)
            || self.waiting.iter().any(waits)
            || self.unlisted.iter().any(waits)
    }

    fn notice(&mut self, method: &str, message: &Value) {
        match method {
            "notifications/initialized" => self
                .out
                .push(Out::Server(json!({"jsonrpc": "2.0", "method": method}))),
            "notifications/cancelled" => self.cancel(method, message),
            _ => {}
        }
    }

    /// The agent takes back a request. Its answer reaches nobody any more.
    fn cancel(&mut self, method: &str, message: &Value) {
        let Some(id) = message.pointer("/params/requestId").cloned() else {
            return;
        };
        if self.open.remove(&written(&id)).is_some() {
            self.dropped.push_back(written(&id));
            if self.dropped.len() > MAX_DROPPED {
                self.dropped.pop_front();
            }
            let known = json!({"jsonrpc": "2.0", "method": method, "params": {"requestId": id}});
            return self.out.push(Out::Server(known));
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
        let agent = self.agent.clone();
        self.judge(Call {
            id,
            agent,
            tool,
            message,
        });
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
            return self.stop(&call, "no", NO_MORE);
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
            self.stop(&call, "no", NO_MORE);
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
            agent: call.agent.clone(),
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
            .insert(written(&call.id), Open::Call(Box::new(call)));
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
        let entry = ToolEntry::new(&call.agent, &call.tool, digest_of(arguments), decision, why);
        self.out.push(Out::Note(Box::new(entry)));
    }

    fn forget_list(&mut self) {
        self.same.clear();
        self.changed.clear();
        self.list_again();
    }

    /// The next call of a tool that is not known waits for a new list.
    fn list_again(&mut self) {
        // A list that is on its way is about the tools as they were.
        self.listing = match self.listing {
            Listing::Asked(page) if page < MAX_PAGES => {
                let first = self.unlisted.first();
                let meta = first.and_then(|c| c.message.pointer("/params/_meta"));
                return self.ask_list(page + 1, None, meta.cloned());
            }
            Listing::Asked(page) => Listing::Asked(page),
            Listing::None | Listing::Done => Listing::None,
        };
    }
}

/// An id as text. `1` and `"1"` are two ids.
fn written(id: &Value) -> String {
    id.to_string()
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
