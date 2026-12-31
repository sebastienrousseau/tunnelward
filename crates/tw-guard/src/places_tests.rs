// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::shared_tests::Room;

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn folders_follow_the_variables_and_ignore_parts_of_a_path() {
    let named = |name: &str| match name {
        "HOME" => Some("/home/ada".into()),
        "XDG_CONFIG_HOME" => Some("/c".into()),
        "XDG_DATA_HOME" => Some("not/whole".into()),
        "XDG_RUNTIME_DIR" => Some("/run/user/1".into()),
        _ => None,
    };
    let places = Places::find(named).unwrap();
    assert_eq!(places.profile("x"), Path::new("/c/tunnelward/guard/x.json"));
    assert_eq!(
        places.data,
        Path::new("/home/ada/.local/share/tunnelward/guard")
    );
    assert_eq!(places.running, Path::new("/run/user/1/tunnelward-guard"));
    assert!(Places::find(|_| None).is_err());
}

#[test]
fn the_key_is_made_one_time_and_for_the_person_only() {
    let room = Room::new();
    let places = room.places();
    let first = places.key().unwrap().public_key();
    assert_eq!(places.key().unwrap().public_key(), first);
    assert_eq!(mode(&places.state.join("key")), 0o600);
    assert_eq!(mode(&places.state), 0o700);
}

#[test]
fn a_key_that_cannot_be_used_is_never_replaced() {
    let room = Room::new();
    let places = room.places();
    keep(&places.state.join("key"), b"no key", true).unwrap();
    assert!(places.key().is_err());
    assert_eq!(std::fs::read(places.state.join("key")).unwrap(), b"no key");
    std::fs::remove_file(places.state.join("key")).unwrap();
    std::fs::create_dir(places.state.join("key")).unwrap();
    assert!(places.key().is_err());
}

#[test]
fn a_file_is_replaced_only_when_asked_and_leaves_no_part() {
    let room = Room::new();
    let path = room.0.join("a/b");
    keep(&path, b"1", false).unwrap();
    keep(&path, b"2", false).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"1");
    keep(&path, b"3", true).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"3");
    assert_eq!(std::fs::read_dir(room.0.join("a")).unwrap().count(), 1);
    assert!(keep(&path.join("c"), b"4", true).is_err());
}
