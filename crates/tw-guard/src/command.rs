// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The commands. Those for programs, such as a settings window, take and
//! give JSON.

use std::io::Read;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::history::history;
use crate::lock;
use crate::look::look;
use crate::places::{Places, is_held, keep};
use crate::profile::{Folder, Profile, SCHEMA, server_name};
use crate::run::run;

/// The help.
const HELP: &str = "\
tunnelward-guard stands between an AI agent and the tools of one server.

  tunnelward-guard look [--folder PATH] [--write PATH] [--network]
                        [--env NAME] -- PROGRAM [ARGUMENT]...
      Start a server locked in, show its tools and a profile, and stop it.
  tunnelward-guard allow NAME   Keep the profile on the input as NAME.
  tunnelward-guard run NAME     Run NAME. An agent starts this.
  tunnelward-guard list         The servers, their tools, and what runs.
  tunnelward-guard log NAME     What NAME was asked for, and what passed.
  tunnelward-guard stop [NAME]  Stop NAME, or every server.
  tunnelward-guard help | --version
";

/// What somebody hears after another word.
const UNKNOWN: &str = "there is no such command. `tunnelward-guard help` lists them";

/// The most that is read of a profile, one byte more than one may have.
const MAX_INPUT: u64 = (1 << 20) + 1;

/// Does what `args` say. What comes back is printed.
///
/// # Errors
///
/// It cannot be done, and why.
pub(crate) fn main(args: &[String]) -> Result<String, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let places = Places::find(|name| std::env::var_os(name).map(PathBuf::from))?;
    match words.as_slice() {
        [] => Ok(HELP.to_owned()),
        [word] => alone(word, &places),
        ["look", rest @ ..] => look(wanted(rest)?, &places).map(|v| pretty(&v)),
        [word, name] => one(word, name, &places),
        _ => Err(UNKNOWN.to_owned()),
    }
}

/// Does what `word` says without a name.
fn alone(word: &str, places: &Places) -> Result<String, String> {
    match word {
        "help" | "--help" | "-h" => Ok(HELP.to_owned()),
        "--version" | "-V" => Ok(format!("tunnelward-guard {}\n", env!("CARGO_PKG_VERSION"))),
        "list" => Ok(pretty(&list(places))),
        "stop" => stop(None, places),
        "look" => look(wanted(&[])?, places).map(|v| pretty(&v)),
        _ => Err(UNKNOWN.to_owned()),
    }
}

/// Does what `word` says with the server `name`.
fn one(word: &str, name: &str, places: &Places) -> Result<String, String> {
    let name = server_name(name)?;
    match word {
        "run" => {
            let (input, output) = (std::io::stdin(), std::io::stdout());
            run(name, places, input, output).map(|()| String::new())
        }
        "allow" => allow(name, places, std::io::stdin()),
        "log" => history(name, places).map(|v| pretty(&v)),
        "stop" => stop(Some(name), places),
        _ => Err(UNKNOWN.to_owned()),
    }
}

fn pretty(value: &Value) -> String {
    format!("{value:#}\n")
}

/// A profile without tools, from the arguments of `look`.
fn wanted(args: &[&str]) -> Result<Profile, String> {
    let mut profile = json!({"schema": SCHEMA, "command": [], "tools": {}});
    let (mut folders, mut environment) = (Vec::new(), Vec::new());
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            "--folder" | "--write" => folders.push(Folder {
                path: value(arg, args.next())?.into(),
                write: arg == "--write",
            }),
            "--env" => environment.push(value(arg, args.next())?),
            "--network" => profile["network"] = true.into(),
            "--" => {
                profile["command"] = args.by_ref().collect();
            }
            _ => return Err(format!("{arg}: put the program after --")),
        }
    }
    profile["folders"] = json!(folders);
    profile["environment"] = json!(environment);
    Profile::parse(&profile.to_string())
}

/// What stands after the option `name`.
fn value<'a>(name: &str, given: Option<&'a str>) -> Result<&'a str, String> {
    given.ok_or_else(|| format!("{name} needs a value"))
}

fn allow(name: &str, places: &Places, input: impl Read) -> Result<String, String> {
    let mut text = String::new();
    input
        .take(MAX_INPUT)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() as u64 == MAX_INPUT {
        return Err("the profile is too large".to_owned());
    }
    let profile = Profile::parse(&text)?;
    keep(
        &places.profile(name),
        pretty(&json!(profile)).as_bytes(),
        true,
    )?;
    Ok(format!(
        "{name} is kept. An agent starts it with: tunnelward-guard run {name}\n"
    ))
}

/// The names of the files in `folder` that end in `.json`.
fn names(folder: &PathBuf) -> Vec<String> {
    let files = std::fs::read_dir(folder).into_iter().flatten().flatten();
    let name =
        |f: std::fs::DirEntry| Some(f.file_name().to_str()?.strip_suffix(".json")?.to_owned());
    let mut names: Vec<_> = files.filter_map(name).collect();
    names.sort();
    names
}

/// Whether the running file `file` belongs to the server `name`.
fn is_of(file: &str, name: &str) -> bool {
    file.rsplit_once('-')
        .is_some_and(|(server, _)| server == name)
}

/// Whether the guard of the running file `file` still runs. One that was
/// killed leaves its file behind.
fn runs(file: &str, places: &Places) -> bool {
    is_held(&places.running.join(format!("{file}.json")))
}

fn list(places: &Places) -> Value {
    let running = names(&places.running);
    let servers = names(&places.config).into_iter().map(|name| {
        let guards = running.iter().filter(|file| is_of(file, &name));
        let guards = guards.filter(|file| runs(file, places)).count();
        match Profile::read(&places.profile(&name)) {
            Ok(profile) => {
                let refusal = lock::refusal(&name, &profile, places);
                json!({"name": name, "running": guards, "profile": profile, "refusal": refusal})
            }
            Err(why) => json!({"name": name, "running": guards, "fault": why}),
        }
    });
    json!({"schema": "tunnelward-guard/list.v1", "servers": servers.collect::<Vec<_>>()})
}

/// Takes away the running files. A guard without its file ends at once.
fn stop(name: Option<&str>, places: &Places) -> Result<String, String> {
    let mut stopped = 0;
    for file in names(&places.running) {
        if name.is_none_or(|n| is_of(&file, n)) {
            stopped += usize::from(runs(&file, places));
            let path = places.running.join(format!("{file}.json"));
            std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(format!("Stopped: {stopped}\n"))
}

#[cfg(test)]
#[path = "command_tests.rs"]
mod tests;
