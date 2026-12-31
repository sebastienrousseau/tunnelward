// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Plays a whole conversation from arbitrary bytes and holds the guard to
//! its two promises. Only the fuzzer and the tests have this module.
//!
//! Each line begins with who speaks: `a` the agent, `s` the server, `p`
//! the person, `t` when the person takes `send` back. The profile allows
//! the tool `read`, asks before `send`, and refuses `drop`.

use serde_json::{Value, json};

use crate::profile::{Profile, SCHEMA};
use crate::relay::{Answer, Out, Relay};
use crate::words::{digest_of, stops_value};

/// A tool as the server of the seeds lists it.
fn tool(name: &str) -> Value {
    json!({"name": name, "inputSchema": {"type": "object"}})
}

fn profile(send: &str) -> Option<Profile> {
    let one = |name, want| json!({"digest": digest_of(&tool(name)), "want": want});
    let text = json!({"schema": SCHEMA, "command": ["server"], "tools": {
        "read": one("read", "allow"), "send": one("send", send), "drop": one("drop", "refuse"),
    }});
    Profile::parse(&text.to_string()).ok()
}

/// What the person has said so far about `send`.
#[derive(Debug, Default)]
struct Said {
    serial: u64,
    once: u32,
    session: bool,
    back: bool,
}

impl Said {
    /// Holds one step of the guard to the promises.
    ///
    /// # Panics
    ///
    /// The guard broke one.
    fn check(&mut self, out: Out) {
        match out {
            Out::Server(message) if message["method"] == "tools/call" => self.passes(&message),
            Out::Agent(message) => {
                let result = message.get("result").and_then(stops_value);
                assert!(result.is_none(), "kept back too little: {message}");
            }
            Out::Ask(question) => {
                assert_eq!(question.tool, "send", "asked about another tool");
                self.serial = question.serial;
            }
            Out::Server(_) | Out::Dismiss | Out::Note(_) => {}
        }
    }

    fn passes(&mut self, message: &Value) {
        let name = &message["params"]["name"];
        if name == "read" {
            return;
        }
        assert_eq!(name, "send", "a tool that nobody allowed");
        assert!(!self.back, "a tool that was taken back");
        if !self.session {
            assert!(self.once > 0, "a call without a yes: {message}");
            self.once -= 1;
        }
    }

    fn answer(&mut self, word: &[u8]) -> Answer {
        match word.first() {
            Some(b'o') => {
                self.once += 1;
                Answer::Once
            }
            Some(b's') => {
                self.session = true;
                Answer::Session
            }
            Some(b'n') => Answer::No,
            _ => Answer::Nothing,
        }
    }
}

/// Plays the lines of `data`.
///
/// # Panics
///
/// The guard let a call pass that nobody allowed, or handed on an answer
/// with hidden text or orders in it.
pub fn play(data: &[u8]) {
    let (Some(asks), Some(back)) = (profile("ask"), profile("refuse")) else {
        return;
    };
    let mut guard = Relay::new(asks);
    let mut said = Said::default();
    for line in data.split(|b| *b == b'\n') {
        let Some((who, rest)) = line.split_first() else {
            continue;
        };
        let message = || serde_json::from_slice(rest).ok();
        let steps = match who {
            b'a' => message().map(|m| guard.agent_said(m)),
            b's' => message().map(|m| guard.server_said(m)),
            b'p' => {
                let answer = said.answer(rest);
                Some(guard.answered(said.serial, answer))
            }
            b't' => {
                said.back = true;
                guard.hold_to(back.clone());
                None
            }
            _ => None,
        };
        steps.into_iter().flatten().for_each(|out| said.check(out));
    }
}

#[cfg(test)]
#[path = "conversation_tests.rs"]
mod tests;
