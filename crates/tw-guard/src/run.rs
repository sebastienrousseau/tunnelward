// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! One session: an agent on one side, a locked server on the other, and
//! the person in between. One loop holds all state; threads only read
//! and write.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tunnelward_audit::{Entry, Settings, Sink, ToolEntry, now_ms};

use crate::ask::{Asking, PROGRAM};
use crate::lock;
use crate::pipe::{Line, Writer, read};
use crate::places::{Places, hold};
use crate::profile::Profile;
use crate::relay::{Answer, Out, Question, Relay};
use crate::words::{PARSE, error};

/// How often the guard looks whether it was stopped.
const BEAT: Duration = Duration::from_millis(500);
/// How long a server may still answer after the agent has gone.
const FAREWELL: Duration = Duration::from_secs(10);
/// The most events that wait.
const MAX_WAIT: usize = 64;

/// What happens to a session.
#[derive(Debug)]
enum Event {
    Agent(Line),
    Server(Line),
    Person(u64, Answer),
}

/// Why a session goes on or ends.
type Go = Result<bool, String>;

struct Session<'a> {
    name: &'a str,
    places: &'a Places,
    file: PathBuf,
    ask: PathBuf,
    relay: Relay,
    agent: Writer,
    server: Writer,
    sink: Sink,
    asking: Option<Asking>,
    /// When the agent left.
    left: Option<Instant>,
    events: SyncSender<Event>,
}

/// Runs the server `name` between `input` and `output`, the agent's side,
/// until one of them ends or the person stops it.
///
/// # Errors
///
/// It cannot start, or it had to stop.
pub(crate) fn run(
    name: &str,
    places: &Places,
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
) -> Result<(), String> {
    let profile = Profile::read(&places.profile(name))?;
    let sink = open_log(name, places)?;
    let mut command = lock::command(name, &profile, places)?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let file = places
        .running
        .join(format!("{name}-{}.json", std::process::id()));
    let about = json!({"schema": "tunnelward-guard/running.v1", "server": name, "since": now_ms()});
    let _held = hold(&file, about.to_string().as_bytes())?;
    let child = command
        .spawn()
        .map_err(|e| format!("{}: {e}", profile.command[0]));
    let ended = child.and_then(|mut child| {
        let (events, take) = sync_channel(MAX_WAIT);
        let ended = connect(&mut child, &events, input).and_then(|server| {
            let mut session = Session {
                name,
                places,
                file: file.clone(),
                ask: profile.ask.clone().unwrap_or_else(|| PROGRAM.into()),
                relay: Relay::new(profile),
                agent: Writer::new(output)?,
                server,
                sink,
                asking: None,
                left: None,
                events,
            };
            let ended = session.last(&take);
            session.end();
            ended
        });
        let _stopped = child.kill();
        let _gone = child.wait();
        ended
    });
    let _removed = std::fs::remove_file(&file);
    ended
}

/// The log of this session: a file of its own, signed line by line.
fn open_log(name: &str, places: &Places) -> Result<Sink, String> {
    crate::places::make(&places.state)?;
    let file = format!("{name}-{}-{}.jsonl", now_ms(), std::process::id());
    // The log holds no address, so it needs no key for pseudonyms.
    let mut settings = Settings::new(places.state.join(file), places.key()?, [0; 32]);
    settings.checkpoint_every = 1;
    Sink::open(settings)
}

fn connect(
    child: &mut Child,
    events: &SyncSender<Event>,
    input: impl Read + Send + 'static,
) -> Result<Writer, String> {
    let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
        return Err("the server has no pipes".to_owned());
    };
    let (agent, server) = (events.clone(), events.clone());
    read(input, move |line| agent.send(Event::Agent(line)).is_ok())?;
    read(from, move |line| server.send(Event::Server(line)).is_ok())?;
    Writer::new(to)
}

impl Session<'_> {
    /// Works until the session ends.
    fn last(&mut self, events: &Receiver<Event>) -> Result<(), String> {
        loop {
            let event = events.recv_timeout(BEAT);
            if !self.file.exists() {
                return Err("the person stopped it".to_owned());
            }
            if !self.goes_on(event)? {
                return Ok(());
            }
        }
    }

    /// Whether the session goes on after `event`, or after some time.
    fn goes_on(&mut self, event: Result<Event, RecvTimeoutError>) -> Go {
        let goes_on = match event {
            Ok(event) => self.happened(event)?,
            Err(RecvTimeoutError::Timeout) => true,
            Err(RecvTimeoutError::Disconnected) => false,
        };
        Ok(goes_on && self.beat()? && !self.has_said_farewell())
    }

    fn happened(&mut self, event: Event) -> Go {
        match event {
            Event::Agent(line) => self.agent_said(line),
            Event::Server(line) => self.server_said(line),
            Event::Person(serial, answer) => self.answered(serial, answer),
        }
    }

    /// Whether the agent left, and nothing it asked for is on its way.
    fn has_said_farewell(&self) -> bool {
        self.left
            .is_some_and(|left| !self.relay.is_busy() || left.elapsed() > FAREWELL)
    }

    fn agent_said(&mut self, line: Line) -> Go {
        match line {
            Line::Message(message) => {
                if !self.hold_to_profile()? {
                    return Ok(false);
                }
                let out = self.relay.agent_said(&message);
                self.act(out)
            }
            Line::Broken => {
                let told = error(&Value::Null, PARSE, "one JSON object on each line");
                self.act(vec![Out::Agent(told)])
            }
            Line::End => {
                // Nobody is there who could wait for the person.
                self.left = Some(Instant::now());
                self.asking.take();
                Ok(self.relay.is_busy())
            }
        }
    }

    fn server_said(&mut self, line: Line) -> Go {
        match line {
            Line::Message(message) => {
                // The guard's own list decides about calls that wait for it.
                if !self.hold_to_profile()? {
                    return Ok(false);
                }
                let out = self.relay.server_said(message);
                self.act(out)
            }
            // A server that prints other text to its answers is common.
            Line::Broken => Ok(true),
            Line::End if self.left.is_some() => Ok(false),
            Line::End => Err("the server ended".to_owned()),
        }
    }

    fn hold_to_profile(&mut self) -> Go {
        let profile = Profile::read(&self.places.profile(self.name))?;
        let out = self.relay.hold_to(profile);
        self.act(out)
    }

    fn answered(&mut self, serial: u64, answer: Answer) -> Go {
        let out = self.decided(serial, answer)?;
        self.act(out)
    }

    /// What the relay makes of an answer.
    fn decided(&mut self, serial: u64, answer: Answer) -> Result<Vec<Out>, String> {
        self.asking.take_if(|a| a.serial == serial);
        // What the person took back while the question was open counts.
        self.hold_to_profile()?;
        Ok(self.relay.answered(serial, answer))
    }

    /// Ends a question that nobody answers. A server that talks all the
    /// time does not keep it open.
    fn beat(&mut self) -> Go {
        match self.asking.take_if(|a| a.is_over()) {
            Some(asking) => self.answered(asking.serial, Answer::Nothing),
            None => Ok(true),
        }
    }

    /// Does what the relay decided, and what follows from it.
    fn act(&mut self, out: Vec<Out>) -> Go {
        let mut steps = VecDeque::from(out);
        while let Some(step) = steps.pop_front() {
            let sent = match step {
                Out::Server(message) => self.server.send(message),
                Out::Agent(message) => self.agent.send(message),
                Out::Note(entry) => self.note(entry)?,
                Out::Dismiss => {
                    self.asking.take();
                    true
                }
                Out::Ask(question) => {
                    steps.extend(self.asks(&question)?);
                    true
                }
            };
            if !sent {
                return Err("a side does not read its messages".to_owned());
            }
        }
        Ok(true)
    }

    /// Writes down a decision. A guard that cannot do that stops.
    fn note(&mut self, entry: Box<ToolEntry>) -> Go {
        self.sink.record(Entry::Tool(entry), None);
        match self.sink.dropped() {
            0 => Ok(true),
            _ => Err("the log cannot be written".to_owned()),
        }
    }

    /// Asks the person, and gives what to do when that is not possible:
    /// without a question there is no yes. After the agent has left, nobody
    /// is there who could use one.
    fn asks(&mut self, question: &Question) -> Result<Vec<Out>, String> {
        let events = self.events.clone();
        let give = move |serial, answer| {
            let _heard = events.send(Event::Person(serial, answer));
        };
        self.asking = match self.left {
            Some(_) => None,
            None => Asking::start(Path::new(&self.ask), self.name, question, give).ok(),
        };
        match self.asking {
            Some(_) => Ok(Vec::new()),
            None => self.decided(question.serial, Answer::Nothing),
        }
    }

    /// Writes down the last lines and gives the agent its last messages.
    fn end(mut self) {
        self.asking.take();
        self.sink.close();
        self.agent.close();
        self.server.close();
        let start = Instant::now();
        while !self.agent.is_done() && start.elapsed() < BEAT {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod tests;
