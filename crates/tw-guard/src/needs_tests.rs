// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use std::os::unix::fs::symlink;

use super::*;
use crate::shared_tests::Room;

/// A Python as uv installs it, and an environment `at` that uses it by the
/// path `by`. Gives back a server in that environment.
fn uv(room: &Room, at: &str, by: &Path) -> PathBuf {
    let base = room.0.join("uv/python/cpython-3.12.7");
    let library = base.join("lib/python3.12");
    let bin = room.0.join(at).join("bin");
    for folder in [&base.join("bin"), &library, &bin] {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::write(library.join("os.py"), "").unwrap();
    room.program("uv/python/cpython-3.12.7/bin/python3.12", "");
    std::fs::write(room.0.join(at).join("pyvenv.cfg"), "home = x\n").unwrap();
    symlink(by.join("bin/python3.12"), bin.join("python")).unwrap();
    let text = format!("#!{}\n", bin.join("python").display());
    room.program(&format!("{at}/bin/server"), &text)
}

/// The folders that the program `named` brings, seen from the room.
fn seen(room: &Room, named: &Path) -> Vec<String> {
    let (parts, _) = of(named, &named.canonicalize().unwrap()).unwrap();
    let shown = |part: &Opened| {
        part.path
            .strip_prefix(&room.0)
            .unwrap()
            .display()
            .to_string()
    };
    let mut all: Vec<_> = parts.iter().map(shown).collect();
    all.sort();
    all
}

const PYTHON: [&str; 2] = [
    "uv/python/cpython-3.12.7/bin",
    "uv/python/cpython-3.12.7/lib",
];

#[test]
fn a_script_of_an_environment_brings_the_python_behind_it() {
    let room = Room::new();
    let script = uv(&room, "venv", &room.0.join("uv/python/cpython-3.12.7"));
    assert_eq!(seen(&room, &script), [&PYTHON[..], &["venv"]].concat());
}

#[test]
fn a_server_that_uv_installed_as_a_tool_brings_its_environment() {
    let room = Room::new();
    let base = room.0.join("uv/python/cpython-3.12.7");
    let script = uv(&room, "uv/tools/server", &base);
    std::fs::create_dir(room.0.join("bin")).unwrap();
    let named = room.0.join("bin/server");
    symlink(script, &named).unwrap();
    let want = [&PYTHON[..], &["uv/tools/server"]].concat();
    assert_eq!(seen(&room, &named), want);
}

#[test]
fn every_linked_folder_on_the_way_to_a_python_can_be_used() {
    let room = Room::new();
    std::fs::create_dir_all(room.0.join("uv/python")).unwrap();
    symlink(room.0.join("uv"), room.0.join("short")).unwrap();
    symlink("cpython-3.12.7", room.0.join("uv/python/cpython-3.12")).unwrap();
    let script = uv(&room, "venv", &room.0.join("short/python/cpython-3.12"));
    let all = seen(&room, &script.with_file_name("python"));
    for folder in ["bin", "lib"] {
        assert!(all.contains(&format!("short/python/cpython-3.12/{folder}")));
        assert!(all.contains(&format!("uv/python/cpython-3.12.7/{folder}")));
    }
}

#[test]
fn what_lies_beside_a_python_stays_closed() {
    let room = Room::new();
    std::fs::create_dir_all(room.0.join("work/bin")).unwrap();
    std::fs::create_dir_all(room.0.join("work/lib/python3.12/site-packages")).unwrap();
    room.program("work/bin/python", "");
    std::fs::create_dir_all(room.0.join("venv/bin")).unwrap();
    std::fs::write(room.0.join("venv/pyvenv.cfg"), "home = x\n").unwrap();
    let python = room.0.join("venv/bin/python");
    symlink(room.0.join("work/bin/python"), &python).unwrap();
    assert_eq!(seen(&room, &python), ["venv", "work/bin"]);
}

#[test]
fn a_folder_that_holds_another_takes_its_place() {
    let room = Room::new();
    std::fs::create_dir_all(room.0.join("app/bin")).unwrap();
    room.program("app/start", "");
    symlink("../start", room.0.join("app/bin/start")).unwrap();
    assert_eq!(seen(&room, &room.0.join("app/bin/start")), ["app"]);
}

#[test]
fn links_that_lead_in_a_circle_come_to_an_end() {
    let room = Room::new();
    std::fs::create_dir(room.0.join("bin")).unwrap();
    symlink("two", room.0.join("bin/one")).unwrap();
    symlink("one", room.0.join("bin/two")).unwrap();
    let mut parts = Parts::default();
    parts.on_the_way(&room.0.join("bin/one"));
    assert_eq!(parts.0.len(), 1);
}

/// Node as nvm installs it, whose `npx` is a script in its library.
fn nvm(room: &Room, node: &str) -> PathBuf {
    let bin = room.0.join("nvm/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(room.0.join("nvm/lib/node_modules/npm/bin")).unwrap();
    let text = format!("#!/usr/bin/env -S A=1 {node}\necho $A\n");
    room.program("nvm/lib/node_modules/npm/bin/npx-cli.js", &text);
    symlink("../lib/node_modules/npm/bin/npx-cli.js", bin.join("npx")).unwrap();
    bin.join("npx")
}

#[test]
fn a_script_of_node_brings_the_node_beside_its_name() {
    let room = Room::new();
    let npx = nvm(&room, "node-of-a-test");
    let real = npx.canonicalize().unwrap();
    let missing = of(&npx, &real).unwrap_err();
    assert!(missing.contains("runs with `node-of-a-test`"), "{missing}");
    room.program("nvm/bin/node-of-a-test", "");
    assert_eq!(seen(&room, &npx), ["nvm/bin", "nvm/lib/node_modules"]);
    assert_eq!(of(&npx, &real).unwrap().1, Some(room.0.join("nvm/bin")));
}

#[test]
fn only_a_program_asked_for_by_name_has_to_be_found() {
    let room = Room::new();
    let asked = |text: &str| runner(&room.program("script", text));
    assert_eq!(asked("#!/usr/bin/env node\n").as_deref(), Some("node"));
    assert_eq!(
        asked("#! /usr/bin/env -S deno run\n").as_deref(),
        Some("deno")
    );
    for other in [
        "#!/bin/sh\n",
        "#!/usr/bin/env ./x\n",
        "#!\n",
        "",
        "\u{7f}ELF",
    ] {
        assert_eq!(asked(other), None, "{other}");
    }
    assert_eq!(
        of(Path::new("/bin/sh"), Path::new("/usr/bin/true"))
            .unwrap()
            .0,
        []
    );
}
