// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use std::sync::mpsc::channel;

use super::*;
use crate::shared_tests::Room;

fn question() -> Question {
    Question {
        serial: 7,
        agent: "Codex".into(),
        tool: "send".into(),
        arguments: json!({"to": "Ada"}),
    }
}

#[test]
fn only_the_three_words_are_an_answer() {
    let words = [
        ("once", Answer::Once),
        ("session", Answer::Session),
        ("no", Answer::No),
        ("yes", Answer::Nothing),
        ("once more and for ever", Answer::Nothing),
    ];
    for (word, answer) in words {
        let room = Room::new();
        let (give, take) = channel();
        let asking = Asking::start(
            &room.asker(word),
            "small",
            &question(),
            move |serial, answer| {
                give.send((serial, answer)).unwrap();
            },
        );
        assert_eq!(take.recv().unwrap(), (7, answer), "{word}");
        assert!(!asking.unwrap().is_over());
    }
}

#[test]
fn a_question_that_is_dropped_is_gone_from_the_screen() {
    let room = Room::new();
    let slow = room.program("slow", "#!/bin/sh\nexec sleep 60\n");
    let (give, take) = channel();
    let asking = Asking::start(&slow, "small", &question(), move |_, answer| {
        give.send(answer).unwrap();
    });
    drop(asking.unwrap());
    assert_eq!(take.recv(), Ok(Answer::Nothing));
}

#[test]
fn a_program_that_is_missing_asks_nobody() {
    let started = Asking::start(Path::new("/nothing/here"), "small", &question(), |_, _| {});
    assert!(started.unwrap_err().contains("/nothing/here"));
}
