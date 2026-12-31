// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What the log says: every decision of the guard, and whether somebody
//! changed it.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use tunnelward_audit::{Entry, verify};

use crate::places::Places;

/// The files of the server `name`, oldest first.
fn files(name: &str, places: &Places) -> Vec<PathBuf> {
    let is_one = |path: &PathBuf| {
        let stem = path.file_name().and_then(|f| f.to_str());
        let stem = stem.and_then(|f| f.strip_suffix(".jsonl"));
        let numbers = stem
            .and_then(|s| s.strip_prefix(name))
            .and_then(|s| s.strip_prefix('-'));
        // Another server may be called `NAME-more`.
        numbers.is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
    };
    let folder = std::fs::read_dir(&places.state)
        .into_iter()
        .flatten()
        .flatten();
    let mut files: Vec<_> = folder.map(|f| f.path()).filter(is_one).collect();
    files.sort();
    files
}

/// The decisions about the tools of `name`, and the files that were
/// changed after the guard signed them.
///
/// # Errors
///
/// The key or a file cannot be read.
pub(crate) fn history(name: &str, places: &Places) -> Result<Value, String> {
    let keys = [places.key()?.public_key()];
    let mut calls = Vec::new();
    let mut changed = Vec::new();
    for path in files(name, places) {
        let shown = |e: std::io::Error| format!("{}: {e}", path.display());
        let file = File::open(&path).map_err(shown)?;
        let report = verify::verify(BufReader::new(file), &keys).map_err(shown)?;
        if let Some(problem) = report.problem {
            changed.push(json!({"file": path, "line": problem.line, "what": problem.what}));
        } else if report.unsigned > 0 {
            changed.push(json!({"file": path, "what": "its end is not signed"}));
        }
        read_calls(&path, &mut calls).map_err(shown)?;
    }
    Ok(json!({
        "schema": "tunnelward-guard/history.v1",
        "server": name,
        "whole": changed.is_empty(),
        "changed": changed,
        "calls": calls,
    }))
}

fn read_calls(path: &Path, calls: &mut Vec<Value>) -> std::io::Result<()> {
    for line in BufReader::new(File::open(path)?).lines() {
        let Ok(line) = serde_json::from_str::<Value>(&line?) else {
            continue;
        };
        let time = line.get("time").cloned();
        if let Ok(Entry::Tool(entry)) = serde_json::from_value(line) {
            calls.push(json!({
                "time": time, "agent": entry.agent, "tool": entry.tool,
                "decision": entry.decision, "why": entry.why,
            }));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
