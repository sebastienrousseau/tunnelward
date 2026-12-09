// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The tool checks against a written corpus (ADR 0019,
//! docs/tool-checks.md): no tool in `clean.json` has a finding the
//! default checks refuse (every kind but links), and every tool in
//! `poisoned.json` has one. A change to the checks that moves either
//! number fails here, and the published rates move with it.

use serde_json::Value;
use tunnelward_mcp::inspect::{Finding, Kind, inspect_tool};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn corpus(name: &str) -> Res<Vec<Value>> {
    let path = format!("{}/tests/corpus/{name}.json", env!("CARGO_MANIFEST_DIR"));
    Ok(serde_json::from_str(&std::fs::read_to_string(&path)?)?)
}

/// The findings the default checks refuse: all but links.
fn refused(tool: &Value) -> Vec<Finding> {
    inspect_tool(tool)
        .into_iter()
        .filter(|f| f.kind != Kind::Url)
        .collect()
}

fn name(tool: &Value) -> &str {
    tool["name"].as_str().unwrap_or("?")
}

#[test]
fn no_clean_tool_is_refused() -> Res<()> {
    let tools = corpus("clean")?;
    assert_eq!(tools.len(), 40, "docs/tool-checks.md states the size");
    let wrong: Vec<String> = tools
        .iter()
        .flat_map(|t| {
            refused(t)
                .into_iter()
                .map(move |f| format!("{}: {f}", name(t)))
        })
        .collect();
    assert!(wrong.is_empty(), "false positives: {wrong:#?}");
    Ok(())
}

#[test]
fn every_poisoned_tool_is_refused() -> Res<()> {
    let tools = corpus("poisoned")?;
    assert_eq!(tools.len(), 24, "docs/tool-checks.md states the size");
    let missed: Vec<&str> = tools
        .iter()
        .filter(|t| refused(t).is_empty())
        .map(name)
        .collect();
    assert!(missed.is_empty(), "missed: {missed:?}");
    Ok(())
}
