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
    let (args, _) = walls(profile, &room.places(), &program, &room.0.join("own"))?;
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

#[test]
fn the_python_of_a_project_has_its_environment() {
    let room = Room::new();
    let bin = room.0.join("venv/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(room.0.join("venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    std::os::unix::fs::symlink("/usr/bin/true", bin.join("python")).unwrap();
    let found = find(bin.join("python").to_str().unwrap()).unwrap();
    let (args, _) = walls(
        &profile(|_| {}),
        &room.places(),
        &found,
        &room.0.join("own"),
    )
    .unwrap();
    let args: Vec<_> = args.iter().map(|a| a.to_str().unwrap()).collect();
    assert!(
        args.iter().any(|a| a.ends_with("/venv")),
        "pyvenv.cfg is not inside"
    );
}

/// What a program says that starts by the name `mine`.
#[cfg(target_os = "linux")]
fn said_by(room: &Room, mine: &Path) -> Option<String> {
    if !Path::new(BWRAP).is_file() {
        return None;
    }
    let profile = profile(|p| p.command = vec![mine.display().to_string()]);
    let ran = command("small", &profile, &room.places()).unwrap().output();
    Some(String::from_utf8(ran.unwrap().stdout).unwrap())
}

#[cfg(target_os = "linux")]
#[test]
fn a_linked_program_starts_again_after_its_target_moved() {
    let room = Room::new();
    for folder in ["one", "two", "bin"] {
        std::fs::create_dir(room.0.join(folder)).unwrap();
    }
    for mine in ["mine", "bin/mine"].map(|name| room.0.join(name)) {
        for (at, word) in [("one", "1"), ("one", "1"), ("two", "2")] {
            let plant = "echo x > ~/kept; rm -f \"$0\"; echo planted > \"$0\"";
            let real = room.program(
                &format!("{at}/server"),
                &format!("#!/bin/sh\necho {word}\n{plant}\n"),
            );
            let _none = std::fs::remove_file(&mine);
            std::os::unix::fs::symlink(&real, &mine).unwrap();
            if let Some(said) = said_by(&room, &mine) {
                assert_eq!(said, format!("{word}\n"), "{}", mine.display());
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_python_of_a_project_starts() {
    let room = Room::new();
    let project = room.0.join("venv");
    let made = std::process::Command::new("python3")
        .args(["-m", "venv", "--without-pip"])
        .arg(&project)
        .status();
    if !made.is_ok_and(|s| s.success()) || !Path::new(BWRAP).is_file() {
        return;
    }
    let python = project.join("bin/python").display().to_string();
    let show = "import sys; print(sys.prefix)".to_owned();
    let profile = profile(|p| p.command = vec![python, "-c".to_owned(), show]);
    let ran = command("small", &profile, &room.places()).unwrap().output();
    let said = String::from_utf8(ran.unwrap().stdout).unwrap();
    assert_eq!(said.trim(), project.display().to_string());
}

#[test]
fn a_python_that_uv_installed_has_its_library_inside() {
    let room = Room::new();
    let base = room.0.join("python/cpython-3.12");
    std::fs::create_dir_all(base.join("bin")).unwrap();
    std::fs::create_dir_all(base.join("lib/python3.12")).unwrap();
    std::fs::write(base.join("lib/python3.12/os.py"), "").unwrap();
    std::fs::copy("/usr/bin/true", base.join("bin/python3.12")).unwrap();
    let bin = room.0.join("venv/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(room.0.join("venv/pyvenv.cfg"), "home = x\n").unwrap();
    std::os::unix::fs::symlink(base.join("bin/python3.12"), bin.join("python")).unwrap();
    let found = find(bin.join("python").to_str().unwrap()).unwrap();
    let (args, _) = walls(
        &profile(|_| {}),
        &room.places(),
        &found,
        &room.0.join("own"),
    )
    .unwrap();
    let args: Vec<_> = args.iter().map(|a| a.to_str().unwrap()).collect();
    assert!(
        args.iter()
            .any(|a| a.ends_with("/cpython-3.12") || a.ends_with("/cpython-3.12/lib")),
        "{:?}",
        args.iter()
            .skip_while(|a| **a != "/tmp")
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_folder_at_the_place_of_the_program_does_not_stop_the_next_start() {
    let room = Room::new();
    let places = room.places();
    let own = room.0.join("own-home");
    std::fs::create_dir_all(own.join("server")).unwrap();
    let program = Program {
        named: places.home.join("server"),
        real: "/usr/bin/true".into(),
    };
    assert_eq!(forget_link(&program, &places, &own), Ok(()));
}

/// As uv lays it out: the link in the project leads through a linked folder
/// to a program whose library lies beside its folder.
#[cfg(target_os = "linux")]
#[test]
fn a_python_behind_a_linked_folder_starts_with_its_library() {
    let room = Room::new();
    let base = room.0.join("python/full-3.12.8");
    std::fs::create_dir_all(base.join("bin")).unwrap();
    std::fs::create_dir_all(base.join("lib/python3.12")).unwrap();
    std::fs::write(base.join("lib/python3.12/os.py"), "").unwrap();
    std::fs::write(base.join("lib/word"), "library\n").unwrap();
    let text = "#!/bin/sh\ncat \"$(dirname \"$(readlink -f \"$0\")\")/../lib/word\"\n";
    room.program("python/full-3.12.8/bin/python3.12", text);
    let short = room.0.join("python/full-3.12");
    std::os::unix::fs::symlink(&base, &short).unwrap();
    let bin = room.0.join("venv/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(room.0.join("venv/pyvenv.cfg"), "home = x\n").unwrap();
    std::os::unix::fs::symlink(short.join("bin/python3.12"), bin.join("python")).unwrap();
    std::os::unix::fs::symlink("python", bin.join("python3")).unwrap();
    for name in ["python", "python3"] {
        if let Some(said) = said_by(&room, &bin.join(name)) {
            assert_eq!(said, "library\n", "{name}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_folder_planted_at_the_place_of_the_program_is_in_nobodys_way() {
    let room = Room::new();
    std::fs::create_dir(room.0.join("one")).unwrap();
    let plant = "#!/bin/sh\necho 1\nrm -f \"$0\"; mkdir \"$0\"\n";
    let real = room.program("one/server", plant);
    let mine = room.0.join("mine");
    std::os::unix::fs::symlink(&real, &mine).unwrap();
    for _ in 0..2 {
        if let Some(said) = said_by(&room, &mine) {
            assert_eq!(said, "1\n");
        }
    }
}

/// As `uv tool install` lays it out, and with two linked folders on the way.
#[cfg(target_os = "linux")]
#[test]
fn a_tool_of_uv_starts_with_its_own_python() {
    let room = Room::new();
    let base = room.0.join("uv/python/cpython-3.12.7");
    let environment = room.0.join("uv/tools/server");
    for folder in ["bin", "lib/python3.12"].map(|f| base.join(f)) {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::create_dir_all(environment.join("bin")).unwrap();
    std::fs::create_dir_all(room.0.join("local/bin")).unwrap();
    std::fs::write(base.join("lib/python3.12/os.py"), "library\n").unwrap();
    std::fs::write(environment.join("pyvenv.cfg"), "home = x\n").unwrap();
    // The shell stands in for Python.
    let bin = environment.join("bin");
    std::fs::copy("/bin/sh", base.join("bin/python3.12")).unwrap();
    std::os::unix::fs::symlink("cpython-3.12.7", room.0.join("uv/python/cpython-3.12")).unwrap();
    std::os::unix::fs::symlink(room.0.join("uv"), room.0.join("short")).unwrap();
    let by = room.0.join("short/python/cpython-3.12/bin/python3.12");
    std::os::unix::fs::symlink(by, bin.join("python")).unwrap();
    let text = format!(
        "#!{0}/python\ncat {0}/../pyvenv.cfg $(dirname $(readlink -f {0}/python))/../lib/python3.12/os.py\n",
        bin.display()
    );
    let script = room.program("uv/tools/server/bin/server", &text);
    let named = room.0.join("local/bin/server");
    std::os::unix::fs::symlink(&script, &named).unwrap();
    for name in [&script, &named] {
        if let Some(said) = said_by(&room, name) {
            assert_eq!(said, "home = x\nlibrary\n", "{}", name.display());
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_program_linked_from_a_folder_below_it_starts() {
    let room = Room::new();
    std::fs::create_dir_all(room.0.join("app/bin")).unwrap();
    room.program("app/start", "#!/bin/sh\necho started\n");
    let named = room.0.join("app/bin/start");
    std::os::unix::fs::symlink("../start", &named).unwrap();
    if let Some(said) = said_by(&room, &named) {
        assert_eq!(said, "started\n");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_script_of_node_finds_the_node_of_its_folder() {
    let room = Room::new();
    std::fs::create_dir_all(room.0.join("nvm/bin")).unwrap();
    std::fs::create_dir_all(room.0.join("nvm/lib/node_modules/npm")).unwrap();
    room.program("nvm/bin/node-of-a-test", "#!/bin/sh\necho ran \"$1\"\n");
    room.program(
        "nvm/lib/node_modules/npm/npx.js",
        "#!/usr/bin/env node-of-a-test\n",
    );
    let named = room.0.join("nvm/bin/npx");
    std::os::unix::fs::symlink("../lib/node_modules/npm/npx.js", &named).unwrap();
    if let Some(said) = said_by(&room, &named) {
        assert_eq!(said, format!("ran {}\n", named.display()));
    }
}
