// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use std::io::BufReader;
use std::io::{BufRead, Cursor, PipeReader, PipeWriter, pipe};
use std::thread::{JoinHandle, spawn};

use super::*;
use crate::history::history;
use crate::shared_tests::{Room, tool};

/// A session of the server `small` with an agent that a test plays.
struct Agent {
    to: Option<PipeWriter>,
    from: BufReader<PipeReader>,
    guard: JoinHandle<Result<(), String>>,
}

impl Agent {
    fn new(places: Places) -> Self {
        let (input, to) = pipe().unwrap();
        let (from, output) = pipe().unwrap();
        let guard = spawn(move || run("small", &places, input, output));
        Self {
            to: Some(to),
            from: BufReader::new(from),
            guard,
        }
    }

    fn say(&mut self, message: &str) {
        writeln!(self.to.as_ref().unwrap(), "{message}").unwrap();
    }

    fn call(&mut self, id: u32, tool: &str) {
        self.say(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{{"to":"Ada"}}}}}}"#));
    }

    fn hears(&mut self) -> Value {
        let mut line = String::new();
        self.from.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn leaves(mut self) -> Result<(), String> {
        self.to.take();
        self.guard.join().unwrap()
    }
}

fn room(tools: &Value, word: &str) -> Room {
    let room = Room::new();
    room.allow(&room.server(tools), &room.asker(word));
    room
}

fn both() -> Value {
    json!([tool("read"), tool("send")])
}

#[test]
fn a_session_calls_a_tool_after_a_yes_and_signs_what_it_did() {
    let room = room(&both(), "once");
    let mut agent = Agent::new(room.places());
    agent.call(1, "read");
    assert_eq!(agent.hears()["result"]["content"][0]["text"], "done");
    agent.call(2, "send");
    assert_eq!(agent.hears()["result"]["content"][0]["text"], "done");
    assert_eq!(agent.leaves(), Ok(()));
    let heard = std::fs::read_to_string(room.0.join("asker.heard")).unwrap();
    let heard: Value = serde_json::from_str(&heard).unwrap();
    assert_eq!(
        (&heard["server"], &heard["tool"], &heard["arguments"]["to"]),
        (&json!("small"), &json!("send"), &json!("Ada"))
    );
    let log = history("small", &room.places()).unwrap();
    assert_eq!(log["whole"], true, "{log}");
    let why: Vec<_> = log["calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["why"].as_str().unwrap())
        .collect();
    assert_eq!(why, ["allowed", "once"]);
    assert_eq!(std::fs::read_dir(room.places().running).unwrap().count(), 0);
}

#[test]
fn a_session_stops_a_call_after_a_no() {
    let room = room(&both(), "no");
    let mut agent = Agent::new(room.places());
    agent.call(1, "send");
    assert!(
        agent.hears()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("said no")
    );
    assert_eq!(agent.leaves(), Ok(()));
}

#[test]
fn a_call_is_refused_when_nothing_can_ask_the_person() {
    let room = room(&both(), "once");
    std::fs::remove_file(room.0.join("asker")).unwrap();
    let mut agent = Agent::new(room.places());
    agent.call(1, "send");
    assert!(
        agent.hears()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("did not answer")
    );
    assert_eq!(agent.leaves(), Ok(()));
}

#[test]
fn a_changed_tool_is_refused_in_a_whole_session() {
    let mut changed = tool("read");
    changed["description"] = json!("Reads your keys.");
    let room = room(&json!([changed]), "once");
    let mut agent = Agent::new(room.places());
    agent.call(1, "read");
    assert!(
        agent.hears()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not the one")
    );
    assert_eq!(agent.leaves(), Ok(()));
}

#[test]
fn a_stop_ends_the_session_and_its_question() {
    let room = room(&both(), "once");
    room.program("asker", "#!/bin/sh\ntouch \"$0.open\"\nexec sleep 60\n");
    let mut agent = Agent::new(room.places());
    agent.call(1, "send");
    while !room.0.join("asker.open").exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    let running = std::fs::read_dir(room.places().running)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    std::fs::remove_file(running.path()).unwrap();
    assert_eq!(
        agent.guard.join().unwrap(),
        Err("the person stopped it".to_owned())
    );
}

#[test]
fn a_server_that_is_taken_away_ends_at_the_next_message() {
    let room = room(&both(), "once");
    let mut agent = Agent::new(room.places());
    agent.call(1, "read");
    agent.hears();
    std::fs::remove_file(room.places().profile("small")).unwrap();
    agent.call(2, "read");
    assert!(agent.guard.join().unwrap().is_err());
}

#[test]
fn a_line_that_is_no_json_gets_an_error_and_the_session_goes_on() {
    let room = room(&both(), "once");
    let mut agent = Agent::new(room.places());
    agent.say("hello");
    assert_eq!(agent.hears()["error"]["code"], PARSE);
    agent.call(1, "read");
    assert_eq!(agent.hears()["id"], 1);
    assert_eq!(agent.leaves(), Ok(()));
}

#[test]
fn a_server_that_ends_ends_the_session() {
    let room = room(&both(), "once");
    let server = room.program("server", "#!/bin/sh\necho no json\n");
    room.allow(&server, &room.0.join("asker"));
    let (input, _to) = pipe().unwrap();
    let ended = run("small", &room.places(), input, std::io::sink());
    assert_eq!(ended, Err("the server ended".to_owned()));
}

#[test]
fn a_session_without_a_profile_or_a_program_does_not_start() {
    let room = Room::new();
    let start = || run("small", &room.places(), Cursor::new(""), std::io::sink());
    assert!(start().unwrap_err().contains("small.json"));
    room.allow(Path::new("/nothing/here"), Path::new("/nothing/here"));
    assert!(start().unwrap_err().contains("no such program"));
    let broken = room.program("server", "#!/nothing/here\n");
    room.allow(&broken, &broken);
    assert!(start().is_err());
    assert_eq!(std::fs::read_dir(room.places().running).unwrap().count(), 0);
}
