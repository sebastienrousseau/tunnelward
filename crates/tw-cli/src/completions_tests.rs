// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn real() -> Usage {
    Usage::parse(crate::USAGE)
}

#[test]
fn commands_collect_their_subcommands_and_flags() {
    let all = words(&real());
    let audit = all.iter().find(|w| w.name == "audit").unwrap();
    for word in ["keygen", "verify", "export", "--out", "--key"] {
        assert!(audit.after.iter().any(|w| w == word), "audit {word}");
    }
    let names: Vec<&str> = all.iter().map(|w| w.name.as_str()).collect();
    let mut unique = names.clone();
    unique.dedup();
    assert_eq!(names, unique, "each command once");
    let dev = all.iter().find(|w| w.name == "dev").unwrap();
    assert!(
        dev.after.iter().all(|w| w.starts_with("--")),
        "dev has no subcommand"
    );
}

#[test]
fn every_shell_names_every_command() {
    let usage = real();
    for shell in SHELLS {
        let script = script(&usage, shell).unwrap();
        for w in words(&usage) {
            assert!(script.contains(&w.name), "{shell}: {}", w.name);
        }
        let version = if shell == "fish" {
            "-l version"
        } else {
            "--version"
        };
        assert!(script.contains(version), "{shell}");
    }
    assert_eq!(script(&usage, "tcsh"), None);
}

#[test]
fn quotes_cannot_end_a_string_early() {
    assert_eq!(quoted("it's", "\\'"), "'it\\'s'");
    assert_eq!(quoted("it's", "''"), "'it''s'");
}
