// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The question to the person. Another program shows it: the guard has no
//! window. It gets the question as JSON and answers with one word.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::Builder;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::relay::{Answer, Question};

/// The program that asks, where the system brings one. It belongs to the
/// system, so that a program of the person cannot take its place.
pub(crate) const PROGRAM: &str = "/usr/lib/tunnelward/ask";
/// How long a question may stay open.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 120 });
/// The longest answer that is read.
const MAX_ANSWER: u64 = 16;

/// A question on the screen.
#[derive(Debug)]
pub(crate) struct Asking {
    /// Which one.
    pub(crate) serial: u64,
    child: Child,
    since: Instant,
}

impl Asking {
    /// Starts `program` with `question` about a tool of `server`. The
    /// answer goes to `give`, in a thread of its own.
    ///
    /// # Errors
    ///
    /// The program does not start.
    pub(crate) fn start(
        program: &Path,
        server: &str,
        question: &Question,
        give: impl FnOnce(u64, Answer) + Send + 'static,
    ) -> Result<Self, String> {
        let text = json!({
            "schema": "tunnelward-guard/ask.v1",
            "server": server,
            "agent": question.agent,
            "tool": question.tool,
            "arguments": question.arguments,
        })
        .to_string();
        let mut command = Command::new(program);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command
            .spawn()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        let (input, output) = (child.stdin.take(), child.stdout.take());
        let serial = question.serial;
        let work = move || {
            // A program that reads no question can still say no.
            let _sent = input.map(|mut to| to.write_all(text.as_bytes()));
            let mut said = String::new();
            let _read = output.map(|from| from.take(MAX_ANSWER).read_to_string(&mut said));
            give(serial, meaning(&said));
        };
        let asking = Self {
            serial,
            child,
            since: Instant::now(),
        };
        Builder::new()
            .name("guard-ask".into())
            .spawn(work)
            .map_err(|e| e.to_string())?;
        Ok(asking)
    }

    /// Whether the person had their time.
    pub(crate) fn is_over(&self) -> bool {
        self.since.elapsed() > PATIENCE
    }
}

impl Drop for Asking {
    fn drop(&mut self) {
        let _stopped = self.child.kill();
        let _ended = self.child.wait();
    }
}

fn meaning(said: &str) -> Answer {
    match said.trim_end_matches('\n') {
        "once" => Answer::Once,
        "session" => Answer::Session,
        "no" => Answer::No,
        _ => Answer::Nothing,
    }
}

#[cfg(test)]
#[path = "ask_tests.rs"]
mod tests;
