// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::places::hold;
use crate::shared_tests::Room;

fn said(args: &[&str]) -> Result<String, String> {
    main(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
}

#[test]
fn the_help_names_every_command_and_an_unknown_one_is_an_error() {
    let help = said(&[]).unwrap();
    for command in ["look", "allow", "run", "list", "log", "stop"] {
        assert!(
            help.contains(&format!("tunnelward-guard {command}")),
            "{command}"
        );
    }
    assert_eq!(said(&["--help"]).unwrap(), help);
    assert!(
        said(&["--version"])
            .unwrap()
            .starts_with("tunnelward-guard 0.")
    );
    assert!(said(&["dance"]).unwrap_err().contains("no such command"));
}

#[test]
fn a_name_that_is_a_path_reaches_no_file() {
    for command in ["run", "allow", "log", "stop"] {
        assert!(
            said(&[command, "../other"])
                .unwrap_err()
                .contains("a name has")
        );
    }
    assert!(said(&["look", "--dance"]).unwrap_err().contains("after --"));
}

#[test]
fn the_words_of_a_look_become_a_profile() {
    let profile = wanted(&[
        "--folder",
        "/a",
        "--write",
        "/b",
        "--network",
        "--env",
        "TOKEN",
        "--",
        "server",
        "--env",
    ])
    .unwrap();
    assert_eq!(profile.command, ["server", "--env"]);
    assert_eq!(
        profile.folders.iter().map(|f| f.write).collect::<Vec<_>>(),
        [false, true]
    );
    assert!(profile.network && profile.locked);
    assert_eq!(profile.environment, ["TOKEN"]);
    assert!(wanted(&["--folder"]).unwrap_err().contains("needs a value"));
    assert!(wanted(&["--"]).unwrap_err().contains("no program"));
}

#[test]
fn a_kept_server_is_listed_and_can_be_stopped() {
    let room = Room::new();
    let places = room.places();
    let text = json!({"schema": SCHEMA, "command": ["server"], "tools": {}}).to_string();
    assert!(
        allow("small", &places, text.as_bytes())
            .unwrap()
            .contains("run small")
    );
    keep(&places.profile("odd"), b"{}", true).unwrap();
    let _guards = ["small-1.json", "small-2.json", "small-er-3.json"]
        .map(|file| hold(&places.running.join(file), b"{}").unwrap());
    let servers = &list(&places)["servers"];
    assert_eq!(
        (&servers[1]["name"], &servers[1]["running"]),
        (&json!("small"), &json!(2))
    );
    assert!(servers[0]["fault"].is_string());
    assert_eq!(stop(Some("small"), &places).unwrap(), "Stopped: 2\n");
    assert_eq!(stop(None, &places).unwrap(), "Stopped: 1\n");
}

#[test]
fn a_guard_that_was_killed_is_not_counted_and_its_file_goes_with_a_stop() {
    let room = Room::new();
    let places = room.places();
    let text = json!({"schema": SCHEMA, "command": ["server"], "tools": {}}).to_string();
    allow("small", &places, text.as_bytes()).unwrap();
    let left = places.running.join("small-1.json");
    let guard = hold(&left, b"{}").unwrap();
    assert_eq!(list(&places)["servers"][0]["running"], 1);
    drop(guard);
    assert!(left.exists());
    assert_eq!(list(&places)["servers"][0]["running"], 0);
    assert_eq!(stop(None, &places).unwrap(), "Stopped: 0\n");
    assert!(!left.exists());
}

#[test]
fn a_profile_with_a_fault_is_not_kept() {
    let room = Room::new();
    let places = room.places();
    assert!(allow("small", &places, &b"{}"[..]).is_err());
    assert!(
        allow("small", &places, std::io::repeat(b' '))
            .unwrap_err()
            .contains("too large")
    );
    assert!(allow("small", &places, &b"\xff"[..]).is_err());
    assert!(!places.profile("small").exists());
}

#[test]
fn the_manual_page_names_each_command_and_option() {
    let page = include_str!("../man/tunnelward-guard.1").replace('\\', "");
    let words = HELP.split(|c: char| c.is_whitespace() || "[]|.".contains(c));
    let mut named = 0;
    for word in words.filter(|w| w.starts_with("--") && w.len() > 2) {
        assert!(page.contains(word), "{word}");
        named += 1;
    }
    let lines = HELP
        .lines()
        .filter_map(|l| l.strip_prefix("  tunnelward-guard "));
    for word in lines.filter_map(|l| l.split(' ').next()) {
        assert!(
            page.contains(&format!(".B tunnelward-guard {word}")),
            "{word}"
        );
        named += 1;
    }
    assert!(named > 10, "{named}");
}
