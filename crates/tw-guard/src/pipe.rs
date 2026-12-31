// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Lines of JSON between programs. A side that sends too much, or that
//! does not read, ends the session: it never stops the guard.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::{Builder, JoinHandle};

use serde_json::Value;

/// The longest message, in bytes: a tool may answer with a picture.
const MAX_LINE: u64 = 32 << 20;
/// The most messages that wait for a side to read them.
const MAX_WAIT: usize = 256;

/// What a reader finds.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Line {
    /// A message.
    Message(Value),
    /// A line that is no JSON.
    Broken,
    /// Nothing more comes.
    End,
}

/// The next line of `from`.
fn next(from: &mut impl BufRead) -> Line {
    let mut line = Vec::new();
    match from.take(MAX_LINE + 1).read_until(b'\n', &mut line) {
        Ok(length) if length > 0 && length as u64 <= MAX_LINE => {}
        _ => return Line::End,
    }
    serde_json::from_slice(&line).map_or(Line::Broken, Line::Message)
}

/// Reads `from` in a thread of its own and hands on each line, the end
/// too, until `give` says that nobody listens.
///
/// # Errors
///
/// The thread cannot start.
pub(crate) fn read(
    from: impl Read + Send + 'static,
    give: impl Fn(Line) -> bool + Send + 'static,
) -> Result<(), String> {
    let work = move || {
        let mut from = BufReader::new(from);
        loop {
            let line = next(&mut from);
            let ends = line == Line::End;
            if !give(line) || ends {
                return;
            }
        }
    };
    let started = Builder::new().name("guard-read".into()).spawn(work);
    started.map(drop).map_err(|e| e.to_string())
}

/// Writes messages in a thread of its own.
#[derive(Debug)]
pub(crate) struct Writer {
    to: Option<SyncSender<Value>>,
    thread: Option<JoinHandle<()>>,
}

impl Writer {
    /// Writes to `to`.
    ///
    /// # Errors
    ///
    /// The thread cannot start.
    pub(crate) fn new(mut to: impl Write + Send + 'static) -> Result<Self, String> {
        let (give, take) = sync_channel::<Value>(MAX_WAIT);
        let work = move || {
            for message in take {
                let sent = writeln!(to, "{message}").and_then(|()| to.flush());
                if sent.is_err() {
                    return;
                }
            }
        };
        let thread = Builder::new().name("guard-write".into()).spawn(work);
        Ok(Self {
            to: Some(give),
            thread: Some(thread.map_err(|e| e.to_string())?),
        })
    }

    /// Sends `message`. `false`: the other side is gone or does not read.
    pub(crate) fn send(&self, message: Value) -> bool {
        self.to
            .as_ref()
            .is_some_and(|to| to.try_send(message).is_ok())
    }

    /// Nothing more is sent; what waits still goes out.
    pub(crate) fn close(&mut self) {
        self.to = None;
    }

    /// Whether everything went out.
    pub(crate) fn is_done(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

#[cfg(test)]
#[path = "pipe_tests.rs"]
mod tests;
