// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use serde_json::json;

use super::*;
use crate::profile::SCHEMA;
use crate::shared_tests::Room;

fn profile(change: impl FnOnce(&mut Profile)) -> Profile {
    let text = json!({"schema": SCHEMA, "command": ["sh", "-c", "true"], "tools": {}});
    let mut profile = Profile::parse(&text.to_string()).unwrap();
    change(&mut profile);
    profile
}

fn told(profile: &Profile, room: &Room, program: &Path) -> Result<String, String> {
    let program = program_at(program).unwrap_or(Program {
        named: program.to_owned(),
        real: program.to_owned(),
    });
    let args = walls(profile, &room.places(), &program, &room.0.join("own"))?;
    let args: Vec<_> = args.iter().map(|a| a.to_str().unwrap()).collect();
    Ok(args.join(" "))
}

fn opens(room: &Room, path: &Path) -> Result<String, String> {
    let folder = Folder {
        path: path.to_owned(),
        write: false,
    };
    told(
        &profile(|p| p.folders = vec![folder]),
        room,
        Path::new("/usr/bin/true"),
    )
}

#[test]
fn a_server_gets_no_network_and_an_empty_home() {
    let room = Room::new();
    let args = told(&profile(|_| {}), &room, Path::new("/usr/bin/true")).unwrap();
    assert!(args.contains("--unshare-all") && !args.contains("--share-net"));
    assert!(args.contains(&format!("--bind {0}/own {0}", room.0.display())));
    assert!(!args.contains("/run"));
    let open = told(
        &profile(|p| p.network = true),
        &room,
        Path::new("/usr/bin/true"),
    )
    .unwrap();
    assert!(open.contains("--share-net"));
}

#[test]
fn a_named_folder_is_open_and_only_writable_when_allowed() {
    let room = Room::new();
    let notes = room.0.join("notes");
    std::fs::create_dir(&notes).unwrap();
    let shown = notes.display();
    assert!(
        opens(&room, &notes)
            .unwrap()
            .contains(&format!("--ro-bind {shown} {shown}"))
    );
    let folder = Folder {
        path: notes.clone(),
        write: true,
    };
    let args = told(
        &profile(|p| p.folders = vec![folder]),
        &room,
        Path::new("/usr/bin/true"),
    );
    assert!(args.unwrap().contains(&format!("--bind {shown} {shown}")));
}

#[test]
fn no_folder_opens_the_whole_home_the_guards_files_or_the_sockets() {
    let room = Room::new();
    let places = room.places();
    std::fs::create_dir_all(&places.config).unwrap();
    std::os::unix::fs::symlink(&room.0, room.0.join("link")).unwrap();
    let config = places.config.clone();
    let above = config.parent().unwrap().parent().unwrap().to_owned();
    let bad = [
        room.0.clone(),
        room.0.join("link"),
        "/".into(),
        "/dev".into(),
        "/tmp/.X11-unix".into(),
        config,
        above,
    ];
    for path in bad {
        assert!(opens(&room, &path).is_err(), "{}", path.display());
    }
    assert!(opens(&room, &room.0.join("missing")).is_err());
}

#[test]
fn a_program_outside_the_system_brings_only_its_own_folder() {
    let room = Room::new();
    std::fs::create_dir(room.0.join("tools")).unwrap();
    let program = room.program("tools/server", "");
    let args = told(&profile(|_| {}), &room, &program).unwrap();
    let folder = room.0.join("tools");
    assert!(args.contains(&format!("--ro-bind {0} {0}", folder.display())));
    let loose = room.program("loose", "");
    assert!(
        told(&profile(|_| {}), &room, &loose).is_err(),
        "its folder is the whole home"
    );
}

#[test]
fn a_linked_program_keeps_its_name_and_brings_the_folder_of_its_target() {
    let room = Room::new();
    let (tools, bin) = (room.0.join("tools"), room.0.join("bin"));
    std::fs::create_dir(&tools).unwrap();
    std::fs::create_dir(&bin).unwrap();
    let real = room.program("tools/server", "");
    let named = bin.join("server");
    std::os::unix::fs::symlink(&real, &named).unwrap();
    let args = told(&profile(|_| {}), &room, &named).unwrap();
    assert!(args.contains(&format!("--ro-bind {0} {0}", tools.display())));
    assert!(args.contains(&format!("--symlink {} {}", real.display(), named.display())));
    assert!(!args.contains(&format!("--ro-bind {}", bin.display())));
    let beside = tools.join("other");
    std::os::unix::fs::symlink(&real, &beside).unwrap();
    let args = told(&profile(|_| {}), &room, &beside).unwrap();
    assert!(
        !args.contains(&beside.display().to_string()),
        "it is there already"
    );
}

#[test]
fn a_program_is_found_by_its_whole_path_or_by_name() {
    assert!(find("sh").unwrap().real.is_absolute());
    assert!(find("/bin/sh").is_some());
    assert!(find("./sh").is_none() && find("no-such-program").is_none());
}

#[test]
fn variables_of_the_loader_never_reach_a_server() {
    assert!(may_pass("GITHUB_TOKEN"));
    assert!(!may_pass("LD_PRELOAD") && !may_pass("HOME"));
}

#[test]
fn a_locked_server_starts_locked_or_not_at_all() {
    let room = Room::new();
    let locked = command(
        "small",
        &profile(|p| p.environment = vec!["USER".into()]),
        &room.places(),
    );
    if Path::new(BWRAP).is_file() {
        assert_eq!(locked.unwrap().get_program(), BWRAP);
    } else {
        assert!(locked.unwrap_err().contains("cannot be locked in"));
    }
    let open = command("small", &profile(|p| p.locked = false), &room.places()).unwrap();
    assert_ne!(open.get_program(), BWRAP);
    assert_eq!(open.get_args().count(), 2);
}

/// Runs `script` locked in, with the home of the test.
#[cfg(target_os = "linux")]
fn inside(room: &Room, script: &str) -> Option<String> {
    if !Path::new(BWRAP).is_file() {
        return None;
    }
    let profile = profile(|p| p.command = ["sh", "-c", script].map(String::from).into());
    let ran = command("small", &profile, &room.places())
        .unwrap()
        .output()
        .unwrap();
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    Some(String::from_utf8(ran.stdout).unwrap())
}

#[cfg(target_os = "linux")]
#[test]
fn a_locked_server_cannot_read_the_keys_or_reach_the_network() {
    let room = Room::new();
    std::fs::create_dir(room.0.join(".ssh")).unwrap();
    std::fs::write(room.0.join(".ssh/id"), "secret").unwrap();
    let script = "cat ~/.ssh/id 2>/dev/null; ls -A ~ | wc -l; ls /run 2>/dev/null; ls /sys/class/net 2>/dev/null; tail -n +3 /proc/net/dev | grep -vc lo:; true";
    if let Some(seen) = inside(&room, script) {
        assert_eq!(seen.split_whitespace().collect::<Vec<_>>(), ["0", "0"]);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn what_a_locked_server_keeps_stays_in_its_own_home() {
    let room = Room::new();
    if inside(&room, "echo kept > ~/note").is_some() {
        assert!(!room.0.join("note").exists());
        assert_eq!(inside(&room, "cat ~/note").unwrap(), "kept\n");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_folder_for_everybody_is_not_opened_whole() {
    assert!(opens(&Room::new(), Path::new("/tmp")).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn a_program_that_reads_its_own_name_finds_its_project() {
    let room = Room::new();
    let project = room.0.join("project");
    std::fs::create_dir(&project).unwrap();
    std::os::unix::fs::symlink("/bin/sh", project.join("mine")).unwrap();
    if !Path::new(BWRAP).is_file() {
        return;
    }
    let mine = project.join("mine").display().to_string();
    let profile = profile(|p| p.command = vec![mine.clone(), "-c".into(), "echo $0".into()]);
    let ran = command("small", &profile, &room.places()).unwrap();
    let ran = { ran }.output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), mine);
}
