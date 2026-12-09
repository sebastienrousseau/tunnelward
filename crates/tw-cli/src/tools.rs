// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `tunnelward tools check`: the tool checks a connector runs on its
//! server's tools (ADR 0019), on a saved `tools/list`, so a server can be
//! vetted before any connector serves it. `tunnelward tools
//! check-results`: the result checks (ADR 0020) on saved `tools/call`
//! answers, to see what a connector would withhold.

use std::fmt::Write as _;
use std::io::Read;

use serde_json::Value;
use tunnelward_connector::{Action, Checks, Described};

use crate::Outcome;
use crate::args::{Args, UsageError};

/// Default for `--max-bytes`: the most input read.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn command(args: &[String]) -> Result<(), Outcome> {
    let results = match args.first().map(String::as_str) {
        Some("check") => false,
        Some("check-results") => true,
        _ => return Err(UsageError("tools needs 'check' or 'check-results'".into()).into()),
    };
    let args = Args::parse(&args[1..], &["max-bytes"])?;
    let [path] = args.positional.as_slice() else {
        return Err(UsageError("tools check needs one <file>, or - for stdin".into()).into());
    };
    let max = args.parsed("max-bytes")?.unwrap_or(MAX_BYTES);
    let text = read(path, max).map_err(Outcome::Failed)?;
    if results {
        check_results(path, &text)
    } else {
        check_tools(path, &text)
    }
}

fn check_tools(path: &str, text: &str) -> Result<(), Outcome> {
    let tools = tools(text).ok_or_else(|| {
        Outcome::Failed(format!(
            "{path}: no tools/list result, tools object or array of tools"
        ))
    })?;
    let (report, refused) = check(&tools).map_err(Outcome::Failed)?;
    print!("{report}");
    if refused == 0 {
        Ok(())
    } else {
        Err(Outcome::Failed(format!(
            "the tool checks refuse {refused} finding(s) (ADR 0019)"
        )))
    }
}

fn check_results(path: &str, text: &str) -> Result<(), Outcome> {
    let found = call_results(text);
    if found.is_empty() {
        return Err(Outcome::Failed(format!(
            "{path}: no tools/call answer, result or array of results"
        )));
    }
    let (report, withheld) = judge_results(&found);
    print!("{report}");
    if withheld == 0 {
        Ok(())
    } else {
        Err(Outcome::Failed(format!(
            "the result checks withhold {withheld} result(s) (ADR 0020)"
        )))
    }
}

/// The `tools/call` results in `text`: a JSON-RPC answer, a result (an
/// object with `content`), or an array of either; or one per line.
fn call_results(text: &str) -> Vec<Value> {
    if let Ok(whole) = serde_json::from_str::<Value>(text) {
        return results_in(&whole);
    }
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .flat_map(|v| results_in(&v))
        .collect()
}

fn results_in(v: &Value) -> Vec<Value> {
    if let Value::Array(all) = v {
        return all.iter().flat_map(results_in).collect();
    }
    let result = v.get("result").unwrap_or(v);
    if result.get("content").is_some_and(Value::is_array) {
        vec![result.clone()]
    } else {
        Vec::new()
    }
}

/// The report, and how many results the default result checks withhold.
fn judge_results(results: &[Value]) -> (String, usize) {
    let checks = Checks::for_results();
    let mut report = String::new();
    let (mut withheld, mut reported) = (0, 0);
    for (i, result) in results.iter().enumerate() {
        let mut refused = false;
        for finding in tunnelward_mcp::inspect::inspect_result(result) {
            let action = match checks.action(finding.kind) {
                Action::Refuse => "withhold",
                Action::Report => "report",
                _ => continue,
            };
            refused |= action == "withhold";
            reported += usize::from(action == "report");
            let _infallible = writeln!(report, "{action}  result {i}: {finding}");
        }
        withheld += usize::from(refused);
    }
    let _infallible = writeln!(
        report,
        "results check: {} results, {withheld} withheld, {reported} reported",
        results.len()
    );
    (report, withheld)
}

/// At most `max` bytes of `path` (`-`: stdin); more is an error.
fn read(path: &str, max: u64) -> Result<String, String> {
    let source: Box<dyn Read> = if path == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?)
    };
    let mut text = String::new();
    source
        .take(max.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| format!("{path}: {e}"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > max {
        return Err(format!("{path}: over {max} bytes (--max-bytes)"));
    }
    Ok(text)
}

/// The tools in `text`: a JSON-RPC response to `tools/list`, its result,
/// or an array of tools; or, line by line, the first message that is one.
fn tools(text: &str) -> Option<Vec<Value>> {
    let whole = serde_json::from_str::<Value>(text).ok();
    whole.as_ref().and_then(listed).or_else(|| {
        text.lines()
            .find_map(|l| listed(&serde_json::from_str(l).ok()?))
    })
}

fn listed(v: &Value) -> Option<Vec<Value>> {
    let tools = v
        .pointer("/result/tools")
        .or_else(|| v.get("tools"))
        .or(Some(v).filter(|v| v.is_array()))?;
    tools.as_array().cloned()
}

/// The report, and how many findings the default checks refuse.
fn check(tools: &[Value]) -> Result<(String, usize), String> {
    let described = Described::new("-", "-", tools)?;
    let checks = Checks::default();
    let mut report = String::new();
    let (mut refused, mut reported) = (0, 0);
    for (tool, finding) in described.findings() {
        let action = match checks.action(finding.kind) {
            Action::Refuse => {
                refused += 1;
                "refuse"
            }
            Action::Report => {
                reported += 1;
                "report"
            }
            _ => continue,
        };
        let name = tunnelward_mcp::inspect::quoted_name(tool);
        let _infallible = writeln!(report, "{action}  tool {name}: {finding}");
    }
    let _infallible = writeln!(
        report,
        "tools check: {} tools, {refused} refused, {reported} reported",
        tools.len()
    );
    Ok((report, refused))
}

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
