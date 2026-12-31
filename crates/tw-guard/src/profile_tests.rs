// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use serde_json::json;

use super::*;
use crate::shared_tests::Room;

fn fault(change: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut profile = json!({"schema": SCHEMA, "command": ["/usr/bin/server"], "tools": {}});
    change(&mut profile);
    Profile::parse(&profile.to_string()).unwrap_err()
}

#[test]
fn a_profile_that_names_only_a_program_opens_nothing() {
    let text = json!({"schema": SCHEMA, "command": ["server"], "tools": {}}).to_string();
    let profile = Profile::parse(&text).unwrap();
    assert!(profile.locked && !profile.network);
    assert!(profile.folders.is_empty() && profile.environment.is_empty());
}

#[test]
fn a_profile_with_a_fault_is_refused_with_the_reason() {
    assert!(fault(|p| p["schema"] = json!("other")).contains("schema"));
    assert!(fault(|p| p["command"] = json!([])).contains("no program"));
    assert!(fault(|p| p["command"] = json!([""])).contains("no program"));
    assert!(fault(|p| p["folders"] = json!([{"path": "notes"}])).contains("whole path"));
    assert!(fault(|p| p["folders"] = json!([{"path": "/a/../b"}])).contains("whole path"));
    assert!(fault(|p| p["ask"] = json!("ask")).contains("whole path"));
    assert!(fault(|p| p["lokced"] = json!(false)).contains("unknown field"));
}

#[test]
fn a_file_that_is_missing_or_too_large_is_no_profile() {
    let room = Room::new();
    let path = room.0.join("p.json");
    assert!(Profile::read(&path).is_err());
    let size = usize::try_from(MAX_PROFILE).unwrap() + 1;
    std::fs::write(&path, " ".repeat(size)).unwrap();
    assert!(Profile::read(&path).unwrap_err().contains("over"));
    std::fs::write(&path, "{}").unwrap();
    assert!(Profile::read(&path).unwrap_err().contains("p.json"));
}

#[test]
fn a_server_name_is_safe_as_a_file_name() {
    for good in ["a", "file-tools", "x_1"] {
        assert_eq!(server_name(good), Ok(good));
    }
    for bad in ["", "-x", "a/b", "..", "A", "a.json", &"x".repeat(65)] {
        assert!(server_name(bad).is_err(), "{bad}");
    }
}
