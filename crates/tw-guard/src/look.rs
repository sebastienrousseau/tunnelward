// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! A first look at a server: it is started locked in, says what it is and
//! what tools it has, and is stopped. No tool is called, and nothing is
//! kept: the person decides on what is shown here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tunnelward_mcp::inspect::{Finding, Kind, inspect_tool, inspect_value};

use crate::lock;
use crate::message::readable;
use crate::pipe::{Line, Writer, read};
use crate::places::Places;
use crate::profile::{Profile, Tool, Want};
use crate::words::{digest_of, instructions};

/// How long a server has for everything it says.
const PATIENCE: Duration = Duration::from_secs(60);
/// The most pages of tools.
const MAX_PAGES: u64 = 100;
/// The most tools.
const MAX_TOOLS: usize = 1000;
/// The version of the protocol that the guard speaks for itself.
const SPOKEN: &str = "2025-11-25";

struct Talk {
    to: Writer,
    from: Receiver<Line>,
    until: Instant,
    id: u64,
}

/// Starts the server of `profile` and tells what it says, with a profile
/// that asks before every tool and refuses those with something hidden.
///
/// # Errors
///
/// It cannot start, or does not answer as a server does.
pub(crate) fn look(mut profile: Profile, places: &Places) -> Result<Value, String> {
    let home = FirstHome::new(places);
    profile.opens = lock::opens(&profile, places)?;
    let mut command = lock::command(&home.name, &profile, places)?;
    let (identity, tools) = heard(&mut command)?;
    let mut shown = Vec::new();
    for tool in &tools {
        shown.extend(described(tool, &mut profile.tools)?);
    }
    let told = identity.get("instructions").cloned().unwrap_or(Value::Null);
    let hides = inspect_value(&told).iter().any(refuses);
    profile.instructions = instructions(&identity).filter(|_| !hides);
    let word = |at: &str| identity.pointer(at).and_then(Value::as_str).map(readable);
    Ok(json!({
        "schema": "tunnelward-guard/look.v1",
        "server": {"name": word("/serverInfo/name"), "version": word("/serverInfo/version")},
        "instructions": told,
        "tools": shown,
        "profile": profile,
    }))
}

/// What the server that `command` starts says about itself and its tools.
fn heard(command: &mut Command) -> Result<(Value, Vec<Value>), String> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = command
        .spawn()
        .map_err(|e| format!("{}: {e}", command.get_program().display()))?;
    let said = Talk::with(&mut child).and_then(|mut talk| {
        let identity = talk.greet()?;
        Ok((identity, talk.tools()?))
    });
    let _stopped = child.kill();
    let _gone = child.wait();
    said
}

/// The home of a server that is only looked at. It is gone afterwards.
struct FirstHome {
    name: String,
    path: PathBuf,
}

impl FirstHome {
    fn new(places: &Places) -> Self {
        // No server that the person keeps can have a name with a dot.
        let name = format!("{FIRST}{}", std::process::id());
        let path = places.data.join(&name);
        clear(&places.data, &name);
        Self { name, path }
    }
}

/// The begin of the name of such a home, before the number of its guard.
const FIRST: &str = ".look-";

/// Removes the homes that a guard left which was stopped in the middle, also
/// one that had the number of this guard.
fn clear(data: &Path, own: &str) {
    for left in std::fs::read_dir(data).into_iter().flatten().flatten() {
        let name = left.file_name().to_string_lossy().into_owned();
        let Some(number) = name.strip_prefix(FIRST) else {
            continue;
        };
        if name == own || !Path::new("/proc").join(number).exists() {
            let _gone = std::fs::remove_dir_all(left.path());
        }
    }
}

impl Drop for FirstHome {
    fn drop(&mut self) {
        let _gone = std::fs::remove_dir_all(&self.path);
    }
}

/// Whether a finding is a reason to refuse a tool from the start.
fn refuses(finding: &Finding) -> bool {
    !matches!(finding.kind, Kind::Url | Kind::Encoded)
}

/// What the person sees of `tool`, which is added to `kept`. A tool without
/// a name cannot be called, so it is left out.
fn described(tool: &Value, kept: &mut BTreeMap<String, Tool>) -> Result<Option<Value>, String> {
    let Some(name) = tool.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let found = inspect_tool(tool);
    let want = if found.iter().any(refuses) {
        Want::Refuse
    } else {
        Want::Ask
    };
    let digest = digest_of(tool);
    // Two tools of one name are two answers to one question.
    if kept
        .insert(name.to_owned(), Tool { digest, want })
        .is_some()
    {
        let name = readable(name);
        return Err(format!("the server has two tools called {name}"));
    }
    let title = tool
        .pointer("/title")
        .or_else(|| tool.pointer("/annotations/title"));
    let found = found
        .iter()
        .map(|f| json!({"kind": f.kind.as_str(), "at": f.at, "detail": f.detail}));
    Ok(Some(json!({
        "name": name,
        "title": title.and_then(Value::as_str).map(readable),
        "description": tool.get("description"),
        "findings": found.collect::<Vec<_>>(),
    })))
}

impl Talk {
    fn with(child: &mut Child) -> Result<Self, String> {
        let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
            return Err("the server has no pipes".to_owned());
        };
        let (give, take) = sync_channel(1);
        read(from, move |line| give.send(line).is_ok())?;
        let until = Instant::now() + PATIENCE;
        Ok(Self {
            to: Writer::new(to)?,
            from: take,
            until,
            id: 0,
        })
    }

    /// The result of `method`.
    fn request(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        self.id += 1;
        let id = Value::from(self.id);
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.to.send(message);
        loop {
            let left = self.until.saturating_duration_since(Instant::now());
            let line = self.from.recv_timeout(left);
            let Line::Message(mut answer) = line.map_err(|_| "the server does not answer")? else {
                continue;
            };
            if answer.get("id") != Some(&id) || answer.get("method").is_some() {
                continue;
            }
            return answer
                .get_mut("result")
                .map(Value::take)
                .ok_or_else(|| format!("the server refuses {method}"));
        }
    }

    fn greet(&mut self) -> Result<Value, String> {
        let agent = json!({"name": "tunnelward-guard", "version": env!("CARGO_PKG_VERSION")});
        let params = json!({"protocolVersion": SPOKEN, "capabilities": {}, "clientInfo": agent});
        let identity = self.request("initialize", &params)?;
        self.to
            .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        Ok(identity)
    }

    fn tools(&mut self) -> Result<Vec<Value>, String> {
        let mut tools = Vec::new();
        let mut params = json!({});
        for _ in 0..MAX_PAGES {
            let mut page = self.request("tools/list", &params)?;
            if let Some(Value::Array(more)) = page.get_mut("tools") {
                tools.append(more);
            }
            if tools.len() > MAX_TOOLS {
                break;
            }
            match page.get("nextCursor").filter(|c| c.is_string()) {
                Some(cursor) => params = json!({"cursor": cursor}),
                None => return Ok(tools),
            }
        }
        Err("the server's list of tools does not end".to_owned())
    }
}

#[cfg(test)]
#[path = "look_tests.rs"]
mod tests;
