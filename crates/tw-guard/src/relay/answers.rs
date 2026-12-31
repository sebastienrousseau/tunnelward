// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What becomes of a server's messages: which of them reach the agent, and
//! with which members.

use serde_json::{Value, json};
use tunnelward_audit::ToolEntry;
use tunnelward_mcp::inspect::{Kind, stops_answer};

use super::{Listing, MAX_PAGES, OWN, Open, Out, Relay, written};
use crate::message::{ABOUT, LIST, PROGRESS, keep_only};
use crate::profile::Want;
use crate::words::{REFUSED, digest_of, instructions, stops_value};

/// The most marks of further pages that are remembered.
const MAX_MARKS: usize = 1000;
/// The longest of them, in bytes.
const MAX_MARK: usize = 4096;

impl Relay {
    pub(super) fn news(&mut self, method: &str, mut message: Value) {
        if method == "notifications/tools/list_changed" {
            let known = json!({"jsonrpc": "2.0", "method": method});
            self.out.push(Out::Agent(known));
            return self.forget_list();
        }
        if method == "notifications/progress" {
            let mut params = message.get_mut("params").map_or(Value::Null, Value::take);
            keep_only(&mut params, PROGRESS);
            if stops_answer(&params).is_none() {
                let known = json!({"jsonrpc": "2.0", "method": method, "params": params});
                self.out.push(Out::Agent(known));
            }
        }
    }

    pub(super) fn answer(&mut self, id: &Value, mut message: Value) {
        if let Listing::Asked(page) = self.listing
            && *id == Value::String(format!("{OWN}{page}"))
        {
            return self.own_list(page, &message);
        }
        let key = written(id);
        let Some(open) = self.open.remove(&key) else {
            // The late answer to a request that was taken back.
            return self.dropped.retain(|each| *each != key);
        };
        if let Some(fault) = message.get("error").filter(|e| !e.is_null()) {
            return self.failed(id, &open, fault);
        }
        let Some(result) = message.get_mut("result").map(Value::take) else {
            return self.refuse(id, REFUSED, "the server sent no answer");
        };
        self.finished(id, &open, result);
    }

    /// The server answered with an error. Its words reach the model too.
    fn failed(&mut self, id: &Value, open: &Open, fault: &Value) {
        if let Some(kind) = stops_answer(fault) {
            return self.withhold(id, open, kind.as_str());
        }
        let known = json!({"jsonrpc": "2.0", "id": id, "error": fault});
        self.out.push(Out::Agent(known));
    }

    fn finished(&mut self, id: &Value, open: &Open, mut result: Value) {
        if asks(&result) {
            return self.withhold(id, open, "asks");
        }
        // The person saw the instructions and the tools that are left. The
        // rest is new to them.
        let stop = match open {
            Open::Call(_) => stops_answer(&result),
            Open::Identity => {
                self.introduce(&mut result);
                stops_beside(&result, "instructions")
            }
            Open::Tools => {
                keep_only(&mut result, LIST);
                self.sift(&mut result);
                self.remember_page(&mut result);
                stops_beside(&result, "tools")
            }
            Open::Other => {
                result = json!({});
                None
            }
        };
        match stop {
            Some(kind) => self.withhold(id, open, kind.as_str()),
            None => self.out.push(Out::Agent(
                json!({"jsonrpc": "2.0", "id": id, "result": result}),
            )),
        }
    }

    /// The agent may ask for the page that this one names, and no other. It
    /// is not told of one that is not remembered.
    fn remember_page(&mut self, result: &mut Value) {
        let Some(mark) = result.get("nextCursor") else {
            return;
        };
        let mark = mark.as_str().filter(|m| m.len() <= MAX_MARK);
        match mark.filter(|_| self.marks.len() < MAX_MARKS) {
            Some(mark) => {
                self.marks.insert(mark.to_owned());
            }
            None => {
                if let Some(members) = result.as_object_mut() {
                    members.remove("nextCursor");
                }
            }
        }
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

/// Whether an answer is not complete, but asks the agent for something.
fn asks(result: &Value) -> bool {
    let kind = result.get("resultType");
    kind.is_some_and(|k| k != "complete") || result.get("inputRequests").is_some()
}

/// Why this answer may not go to an agent, without its member `seen`.
fn stops_beside(result: &Value, seen: &str) -> Option<Kind> {
    let mut rest = result.clone();
    rest.as_object_mut()?.remove(seen);
    stops_value(&rest)
}
