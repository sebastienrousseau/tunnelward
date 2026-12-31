// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use tunnelward_audit::{Settings, Sink, ToolEntry};

use super::*;
use crate::places::make;
use crate::shared_tests::Room;

/// Writes two decisions about a tool of `small`, and gives the file.
fn logged(room: &Room, name: &str) -> PathBuf {
    let places = room.places();
    let key = places.key().unwrap();
    let path = places.state.join(name);
    let mut settings = Settings::new(path.clone(), key, [0; 32]);
    settings.checkpoint_every = 1;
    let sink = Sink::open(settings).unwrap();
    for tool in ["read", "send"] {
        let entry = ToolEntry::new("Codex", tool, "00".to_owned(), "passed", "once");
        sink.record(Entry::Tool(Box::new(entry)), None);
    }
    sink.close();
    path
}

#[test]
fn a_whole_log_tells_each_decision_of_its_server_only() {
    let room = Room::new();
    logged(&room, "small-1-2.jsonl");
    logged(&room, "small-er-1-2.jsonl");
    logged(&room, "small-2-1-2.jsonl");
    let log = history("small", &room.places()).unwrap();
    assert_eq!(log["whole"], true);
    assert_eq!(log["calls"].as_array().unwrap().len(), 2);
    assert_eq!(log["calls"][1]["tool"], "send");
}

#[test]
fn a_changed_log_is_named() {
    let room = Room::new();
    let path = logged(&room, "small-1-2.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("\"passed\"", "\"refused\"", 1)).unwrap();
    let log = history("small", &room.places()).unwrap();
    assert_eq!(log["whole"], false);
    assert_eq!(log["changed"][0]["line"], 2);
}

#[test]
fn a_log_without_its_signed_end_is_named() {
    let room = Room::new();
    let path = logged(&room, "small-1-2.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    let cut = text.trim_end().rfind('\n').unwrap() + 1;
    std::fs::write(&path, &text[..cut]).unwrap();
    let log = history("small", &room.places()).unwrap();
    assert_eq!(log["changed"][0]["what"], "its end is not signed");
}

#[test]
fn a_server_that_never_ran_has_an_empty_log() {
    let room = Room::new();
    make(&room.places().state).unwrap();
    let log = history("small", &room.places()).unwrap();
    assert_eq!((&log["whole"], &log["calls"]), (&json!(true), &json!([])));
}
