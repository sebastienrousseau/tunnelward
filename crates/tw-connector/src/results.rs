// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The result checks (ADR 0020): the tool checks of ADR 0019, run on
//! every `tools/call` result before it goes back to the agent.
//!
//! A tool's answer reaches the model as text, so a server, or whatever
//! the tool read (a web page, an email, an issue), can steer the agent
//! through it at call time, past any review of the tool's definition.
//! [`tunnelward_mcp::inspect::inspect_result`] finds; [`ResultChecks`]
//! decides. A result with a finding of a kind set to
//! [`Action::Refuse`](crate::Action) is withheld: the agent gets a
//! JSON-RPC error, code -32001 with `data.tw_error` `TW-C011`, naming
//! the kind and where it was, never the text itself. Every finding, a
//! withheld one or one reported, is sent to
//! [`Pinned::result_findings`](crate::Pinned::result_findings) with its
//! detail, for the operator, and named without it on the answer for the
//! gateway's audit log ([`tunnelward_mcp::inspect::Reported`]).
//! Gateway-blind answers name none (ADR 0016).

use std::fmt;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use tokio::sync::broadcast;
use tunnelward_mcp::inspect::{
    Finding, HEADER, Kind, MAX_REPORTED, Reported, inspect_result, quoted_name,
};

use crate::{Action, Checks};

/// The default most bytes of an answer to `tools/call` read whole.
pub const DEFAULT_MAX_RESULT: usize = tunnelward_mcp::MAX_BODY;

/// The error id of a withheld result.
const WITHHELD_ID: &str = "TW-C011";

/// What the result checks do: an action per kind, and the most bytes
/// of an answer read whole.
///
/// The default ([`Checks::for_results`]) withholds a result with
/// hidden Unicode or text addressed to the model, reports encoded and
/// unreadable text, and ignores links and names. An answer over
/// `max_bytes` is judged as [`Kind::Unreadable`]: reported and passed
/// on unread by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultChecks {
    checks: Checks,
    max_bytes: usize,
}

impl Default for ResultChecks {
    fn default() -> Self {
        Self::new(Checks::for_results(), DEFAULT_MAX_RESULT)
    }
}

impl ResultChecks {
    /// `checks`, reading answers of at most `max_bytes` whole.
    #[must_use]
    pub const fn new(checks: Checks, max_bytes: usize) -> Self {
        Self { checks, max_bytes }
    }

    /// What each kind of finding does.
    #[must_use]
    pub const fn checks(&self) -> &Checks {
        &self.checks
    }

    /// The most bytes of an answer read whole.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// A finding in one tool's result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResultFinding {
    /// The tool called, as the agent named it.
    pub tool: String,
    /// What was found, with its text quoted.
    pub finding: Finding,
    /// Whether the result was withheld from the agent.
    pub withheld: bool,
}

impl fmt::Display for ResultFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = if self.withheld { "withheld" } else { "passed" };
        let tool = quoted_name(&self.tool);
        write!(f, "tool {tool} result {what}: {}", self.finding)
    }
}

/// A `tools/call` request: its id and the tool it names.
pub(crate) type Call = (Value, String);

/// What the checks made of one answer: the errors that replace the
/// withheld results, each with its id, and every finding reported.
#[derive(Debug, Default)]
pub(crate) struct Verdicts {
    pub(crate) errors: Vec<(Value, Value)>,
    pub(crate) reported: Vec<Reported>,
}

/// Names `reported` on `headers` for the gateway, withheld findings
/// first, at most [`MAX_REPORTED`].
pub(crate) fn report(headers: &mut HeaderMap, reported: &[Reported]) {
    let name = HeaderName::from_static(HEADER);
    let withheld = reported.iter().filter(|r| r.withheld);
    let passed = reported.iter().filter(|r| !r.withheld);
    for one in withheld.chain(passed).take(MAX_REPORTED) {
        if let Ok(value) = HeaderValue::from_str(&one.encode()) {
            headers.append(name.clone(), value);
        }
    }
}

/// Removes any finding header from `headers`: only the connector's own
/// checks name findings, never the server behind it.
pub(crate) fn unreported(headers: &mut HeaderMap) {
    headers.remove(HEADER);
}

/// The checks and where their findings go.
#[derive(Debug)]
pub(crate) struct Screen {
    checks: ResultChecks,
    findings: broadcast::Sender<ResultFinding>,
}

impl Screen {
    pub(crate) fn new(checks: ResultChecks) -> Self {
        Self {
            checks,
            findings: broadcast::Sender::new(256),
        }
    }

    pub(crate) const fn max_bytes(&self) -> usize {
        self.checks.max_bytes
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<ResultFinding> {
        self.findings.subscribe()
    }

    /// What the checks make of `answers` to `calls`.
    pub(crate) fn verdicts(&self, calls: &[Call], answers: &[Value]) -> Verdicts {
        let mut verdicts = Verdicts::default();
        for (id, tool) in calls {
            let Some(result) = answers
                .iter()
                .find(|a| a.get("id") == Some(id))
                .and_then(|a| a.get("result"))
            else {
                continue;
            };
            let found = inspect_result(result);
            if let Some(why) = self.judge(tool, found, &mut verdicts.reported) {
                verdicts.errors.push((id.clone(), withheld(id, &why)));
            }
        }
        verdicts
    }

    /// An answer too large to read: what [`Kind::Unreadable`] does to
    /// it. Its errors are the answers that replace it, if it is
    /// withheld.
    pub(crate) fn too_large(&self, calls: &[Call]) -> Verdicts {
        let detail = format!("the answer is over {} bytes", self.max_bytes());
        let mut verdicts = Verdicts::default();
        for (id, tool) in calls {
            let found = vec![unreadable("", &detail)];
            if let Some(why) = self.judge(tool, found, &mut verdicts.reported) {
                verdicts.errors.push((id.clone(), withheld(id, &why)));
            }
        }
        verdicts
    }

    /// Sends every finding in `found` that is not allowed, and adds it
    /// to `reported`; the reason to withhold the result, if one is
    /// refused.
    fn judge(
        &self,
        tool: &str,
        found: Vec<Finding>,
        reported: &mut Vec<Reported>,
    ) -> Option<String> {
        let mut why: Option<String> = None;
        for finding in found {
            let action = self.checks.checks.action(finding.kind);
            if action == Action::Allow {
                continue;
            }
            let refused = action == Action::Refuse;
            if refused && why.is_none() {
                let at = if finding.at.is_empty() {
                    "/"
                } else {
                    &finding.at
                };
                why = Some(format!("{} at {at}", finding.kind));
            }
            reported.push(Reported {
                tool: tool.to_owned(),
                kind: finding.kind,
                at: finding.at.clone(),
                withheld: refused,
            });
            let _sent = self.findings.send(ResultFinding {
                tool: tool.to_owned(),
                finding,
                withheld: refused,
            });
        }
        why
    }
}

fn unreadable(at: &str, detail: &str) -> Finding {
    Finding::new(Kind::Unreadable, at, detail)
}

/// The `tools/call` requests among `messages`.
pub(crate) fn calls(messages: &[Value]) -> Vec<Call> {
    messages
        .iter()
        .filter(|m| m.get("method").and_then(Value::as_str) == Some("tools/call"))
        .filter_map(|m| {
            let id = m.get("id").filter(|id| !id.is_null())?;
            let tool = m.pointer("/params/name").and_then(Value::as_str);
            Some((id.clone(), tool.unwrap_or("").to_owned()))
        })
        .collect()
}

/// The JSON-RPC error that replaces a withheld result. It names the
/// kind and where, never the text.
fn withheld(id: &Value, why: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": crate::tools::CHANGED,
            "message": format!("tunnelward: the result checks withheld this result: {why} (ADR 0020)"),
            "data": { "tw_error": WITHHELD_ID },
        },
    })
}

/// `message`, or the error that replaces it.
fn replaced(message: Value, errors: &[(Value, Value)]) -> Value {
    let found = message
        .get("id")
        .and_then(|id| errors.iter().find(|(e, _)| e == id));
    match found {
        Some((_, error)) => error.clone(),
        None => message,
    }
}

/// `answers` with the withheld ones replaced.
pub(crate) fn replace_all(answers: Vec<Value>, errors: &[(Value, Value)]) -> Vec<Value> {
    answers.into_iter().map(|a| replaced(a, errors)).collect()
}

/// One JSON text, a message or a batch, with the withheld answers
/// replaced; `None` when it is not JSON or carries none of them.
fn replace_text(text: &str, errors: &[(Value, Value)]) -> Option<String> {
    let value = serde_json::from_str::<Value>(text).ok()?;
    let carries = |m: &Value| {
        m.get("id")
            .is_some_and(|id| errors.iter().any(|(e, _)| e == id))
    };
    let value = match value {
        Value::Array(all) if all.iter().any(carries) => Value::Array(replace_all(all, errors)),
        one if carries(&one) => replaced(one, errors),
        _ => return None,
    };
    Some(value.to_string())
}

/// An answer's body with the withheld answers replaced: a JSON body,
/// or each server-sent event's `data`, its other fields kept.
pub(crate) fn rewrite(event_stream: bool, body: &[u8], errors: &[(Value, Value)]) -> Bytes {
    let text = String::from_utf8_lossy(body);
    if !event_stream {
        return replace_text(&text, errors)
            .map_or_else(|| Bytes::copy_from_slice(body), Bytes::from);
    }
    let text = text.replace("\r\n", "\n");
    let mut out = String::with_capacity(text.len());
    for event in text.split_inclusive("\n\n") {
        out.push_str(&rewrite_event(event, errors));
    }
    Bytes::from(out)
}

/// One server-sent event with its `data` replaced when it carries a
/// withheld answer.
fn rewrite_event(event: &str, errors: &[(Value, Value)]) -> String {
    let data: Vec<&str> = event
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .map(str::trim_start)
        .collect();
    let joined = data.join("\n");
    let Some(new) = replace_text(&joined, errors) else {
        return event.to_owned();
    };
    let mut out = String::new();
    for line in event.lines().filter(|l| !l.starts_with("data:")) {
        if !line.is_empty() {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("data: ");
    out.push_str(&new);
    out.push_str("\n\n");
    out
}

#[cfg(test)]
#[path = "results_tests.rs"]
mod tests;
