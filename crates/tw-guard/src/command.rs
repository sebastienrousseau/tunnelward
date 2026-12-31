// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The commands. Those for programs, such as a settings window, take and
//! give JSON.

use std::io::Read;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::history::history;
use crate::look::look;
use crate::places::{Places, keep};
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
        [] | ["help" | "--help" | "-h"] => Ok(HELP.to_owned()),
        ["--version" | "-V"] => Ok(format!("tunnelward-guard {}\n", env!("CARGO_PKG_VERSION"))),
        ["run", name] => {
            run(
                server_name(name)?,
                &places,
                std::io::stdin(),
                std::io::stdout(),
            )?;
            Ok(String::new())
        }
        ["look", rest @ ..] => look(wanted(rest)?, &places).map(|v| pretty(&v)),
        ["allow", name] => allow(server_name(name)?, &places, std::io::stdin()),
        ["list"] => Ok(pretty(&list(&places))),
        ["log", name] => history(server_name(name)?, &places).map(|v| pretty(&v)),
        ["stop"] => stop(None, &places),
        ["stop", name] => stop(Some(server_name(name)?), &places),
        _ => Err("there is no such command. `tunnelward-guard help` lists them".to_owned()),
    }
}

fn pretty(value: &Value) -> String {
    format!("{value:#}\n")
}

/// A profile without tools, from the arguments of `look`.
fn wanted(args: &[&str]) -> Result<Profile, String> {
    let mut profile = json!({"schema": SCHEMA, "command": [], "tools": {}});
    let mut folders = Vec::new();
    let mut environment = Vec::new();
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg {
            "--folder" => folders.push(Folder {
                path: value()?.into(),
                write: false,
            }),
            "--write" => folders.push(Folder {
                path: value()?.into(),
                write: true,
            }),
            "--env" => environment.push(value()?),
            "--network" => profile["network"] = true.into(),
            "--" => {
                profile["command"] = args.by_ref().collect();
                break;
            }
            _ => return Err(format!("{arg}: put the program after --")),
        }
    }
    profile["folders"] = json!(folders);
    profile["environment"] = json!(environment);
    Profile::parse(&profile.to_string())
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

fn list(places: &Places) -> Value {
    let running = names(&places.running);
    let servers = names(&places.config).into_iter().map(|name| {
        let guards = running.iter().filter(|file| is_of(file, &name)).count();
        match Profile::read(&places.profile(&name)) {
            Ok(profile) => json!({"name": name, "running": guards, "profile": profile}),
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
            let path = places.running.join(format!("{file}.json"));
            std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            stopped += 1;
        }
    }
    Ok(format!("Stopped: {stopped}\n"))
}

#[cfg(test)]
#[path = "command_tests.rs"]
mod tests;
