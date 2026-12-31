// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn seed(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../fuzz/seeds/guard/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path).unwrap()
}

#[test]
fn every_seed_conversation_keeps_the_promises() {
    let folder = format!("{}/../../fuzz/seeds/guard", env!("CARGO_MANIFEST_DIR"));
    let seeds: Vec<_> = std::fs::read_dir(folder).unwrap().collect();
    assert!(seeds.len() >= 7);
    for one in seeds {
        play(&std::fs::read(one.unwrap().path()).unwrap());
    }
    play(b"\n?\na{\np");
}

#[test]
fn the_seed_conversations_reach_the_question_and_the_answer() {
    let mut guard = Relay::new(profile("ask").unwrap());
    let mut steps = Vec::new();
    for line in seed("once").split(|b| *b == b'\n').take(3) {
        let (who, rest) = line.split_first().unwrap();
        steps = match who {
            b'a' => guard.agent_said(serde_json::from_slice(rest).unwrap()),
            b's' => guard.server_said(serde_json::from_slice(rest).unwrap()),
            _ => guard.answered(1, Answer::Once),
        };
    }
    assert!(
        steps
            .iter()
            .any(|s| matches!(s, Out::Server(m) if m["params"]["name"] == "send"))
    );
}

#[test]
#[should_panic(expected = "a call without a yes")]
fn a_call_that_nobody_allowed_is_told() {
    let call = json!({"method": "tools/call", "params": {"name": "send"}});
    Said::default().check(Out::Server(call));
}

#[test]
#[should_panic(expected = "kept back too little")]
fn an_answer_with_hidden_text_is_told() {
    Said::default().check(Out::Agent(
        json!({"result": {"content": [{"type": "text", "text": "a\u{e0041}"}]}}),
    ));
}
