// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What a server can leave behind for its next start.

use super::tests::{profile, told};
use super::*;
use crate::shared_tests::Room;

/// A project with an environment, whose server may write to all of it.
fn project(room: &Room) -> Profile {
    let bin = room.0.join("project/.venv/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(room.0.join("project/data")).unwrap();
    std::fs::create_dir_all(room.0.join(".ssh")).unwrap();
    std::fs::write(room.0.join(".ssh/id"), "secret").unwrap();
    std::fs::write(room.0.join("project/.venv/pyvenv.cfg"), "home = x\n").unwrap();
    let text =
        "#!/bin/sh\necho x > ~/project/data/x; echo x > \"$0\"; cat \"$0\" ~/project/data/x\n";
    let server = room.program("project/.venv/bin/server", text);
    std::os::unix::fs::symlink("/bin/sh", bin.join("python")).unwrap();
    let folder = |path: &str, write| Folder {
        path: room.0.join(path),
        write,
    };
    let mut profile = profile(|p| p.command = vec![server.display().to_string()]);
    profile.folders = vec![folder("project", true), folder("project/data", false)];
    profile
}

/// What a server could leave behind for its next start.
#[test]
fn a_server_opens_no_folder_by_changing_its_own_files() {
    for (at, target) in [
        (".venv/bin/python", ".ssh/not-there"),
        (".venv/bin/server", ".ssh/id"),
        (".venv", ".ssh"),
        ("data", ".ssh"),
    ] {
        let room = Room::new();
        let mut profile = project(&room);
        let places = room.places();
        profile.opens = super::opens(&profile, &places).unwrap();
        let place = room.0.join("project").join(at);
        std::fs::rename(&place, room.0.join("project/old")).unwrap();
        std::os::unix::fs::symlink(room.0.join(target), &place).unwrap();
        let why = command("small", &profile, &places).unwrap_err();
        let is_new = why.contains("now open") && why.contains("/.ssh, which you");
        // Without its environment there is no such program any more.
        assert!(is_new || at == ".venv", "{at}: {why}");
        assert_eq!(refusal("small", &profile, &places), Some(why));
    }
}

#[test]
fn a_profile_that_does_not_say_what_is_open_starts_nothing() {
    let room = Room::new();
    let why = command("small", &project(&room), &room.places()).unwrap_err();
    assert!(why.contains("Look at it again"), "{why}");
}

#[test]
fn a_folder_within_another_is_opened_after_it() {
    let room = Room::new();
    let profile = project(&room);
    let args = told(&profile, &room, Path::new(&profile.command[0])).unwrap();
    let at = |how: &str, path: &str| {
        let path = room.0.join(path).display().to_string();
        args.find(&format!("--{how} {path} {path}")).unwrap()
    };
    assert!(at("bind", "project") < at("ro-bind", "project/.venv"));
    assert!(at("bind", "project") < at("ro-bind", "project/data"));
}

#[test]
fn a_link_in_an_open_folder_is_not_opened_a_second_time() {
    let room = Room::new();
    let profile = project(&room);
    let python = room.0.join("python/bin");
    std::fs::create_dir_all(&python).unwrap();
    room.program("python/bin/python3", "");
    std::os::unix::fs::symlink(room.0.join("python"), room.0.join("project/py")).unwrap();
    let link = room.0.join("project/.venv/bin/python");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("../../py/bin/python3", &link).unwrap();
    let paths: Vec<_> = super::opens(&profile, &room.places()).unwrap();
    let paths: Vec<_> = paths.into_iter().map(|o| o.path).collect();
    assert!(paths.contains(&python) && !paths.contains(&room.0.join("project/py/bin")));
}

#[cfg(target_os = "linux")]
#[test]
fn a_server_cannot_change_its_own_program_in_a_folder_it_may_write_to() {
    let room = Room::new();
    let mut profile = project(&room);
    let program = room.0.join("project/.venv/bin/server");
    let before = std::fs::read_to_string(&program).unwrap();
    profile.folders.pop();
    if !Path::new(BWRAP).is_file() {
        return;
    }
    let ran = super::tests::allowed(profile, &room)
        .unwrap()
        .output()
        .unwrap();
    let said = String::from_utf8(ran.stdout).unwrap();
    assert_eq!(said, format!("{before}x\n"));
    assert_eq!(std::fs::read_to_string(&program).unwrap(), before);
}
