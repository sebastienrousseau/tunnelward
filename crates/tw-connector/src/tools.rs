// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The server a connector registered with, and the guard that holds it
//! there (ADR 0017).
//!
//! At start the connector asks its MCP server who it is (`initialize`)
//! and what tools it has (`tools/list`), and registers with that
//! [`McpDescriptor`]: the gateway checks the name and version against
//! the route's attestation and records all three in its audit log.
//!
//! The guard then reads every `initialize` and `tools/list` answer on
//! its way back to an agent. An answer that names another server or
//! version, or a tool that is new or whose definition changed (a rug
//! pull: a tool rewritten after it was reviewed), is replaced with a
//! JSON-RPC error. With [`OnChange::Block`] it stays refused until the
//! connector restarts; with [`OnChange::Reregister`] the connector takes
//! the new set and registers again, so the gateway admits it afresh. A
//! tool that disappears is not a change the guard stops.
//!
//! A tool's digest is SHA-256 over its JSON with keys sorted and no
//! whitespace; the list's digest is SHA-256 over every tool's name and
//! digest, in name order.
//!
//! Every tool is also read by the tool checks (ADR 0019): [`Described`]
//! keeps their findings, and two tools whose names share a key
//! ([`name_key`]: `get-user` and `Get_User`) are refused, as an agent
//! could not tell them apart. With [`OnChange::Reregister`], a change
//! the [`Checks`](crate::Checks) refuse is not taken: the answer is
//! refused with `TW-C010` and the connector stays on the tools it had.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::digest::{SHA256, digest};
use serde_json::{Value, json};
use tokio::sync::{broadcast, watch};
use tunnelward_mcp::inspect::{Finding, inspect_tool, name_key, quoted_name};
use tunnelward_proto::{McpDescriptor, ToolDigest, tools_digest_input};

use crate::Checks;
use crate::results::{self, ResultChecks, ResultFinding, Screen};

/// The JSON-RPC error code of an answer the guard refuses (in the range
/// JSON-RPC leaves to servers).
pub(crate) const CHANGED: i64 = -32001;

/// The error id the refusal carries in `data.tw_error`, as the gateway's
/// own refusals do, so a client can tell it from a policy denial
/// (`TW-P001`), which shares the code.
const CHANGED_ID: &str = "TW-C009";

/// The error id of an answer refused because the tool checks refuse the
/// change it carries (ADR 0019).
const CHECKED_ID: &str = "TW-C010";

/// Why the guard stops an answer, and the error id it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stop {
    pub(crate) why: String,
    pub(crate) id: &'static str,
}

impl Stop {
    fn changed(why: String) -> Self {
        Self {
            why,
            id: CHANGED_ID,
        }
    }
}

impl From<Stop> for String {
    fn from(stop: Stop) -> Self {
        stop.why
    }
}

/// What the guard does when the server changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum OnChange {
    /// Refuse the changed answers until the connector restarts.
    #[default]
    Block,
    /// Take the change and register again, so the gateway decides.
    Reregister,
}

/// A server as it described itself: its name, version and tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    name: String,
    version: String,
    tools: BTreeMap<String, [u8; 32]>,
    /// The tool checks' findings, by tool name; a tool with none is not
    /// here.
    findings: BTreeMap<String, Vec<Finding>>,
}

impl Described {
    /// `name` and `version` (from `serverInfo`) with `tools` (every
    /// `tools/list` page together).
    ///
    /// Every tool is read by the tool checks; [`Checks::judge`] decides
    /// what their findings do.
    ///
    /// # Errors
    ///
    /// A tool without a string `name`, or two tools whose names share a
    /// key ([`name_key`]): the same name twice, or `get-user` beside
    /// `Get_User`.
    pub fn new(name: &str, version: &str, tools: &[Value]) -> Result<Self, String> {
        let mut described = Self {
            name: name.to_owned(),
            version: version.to_owned(),
            tools: BTreeMap::new(),
            findings: BTreeMap::new(),
        };
        let mut keys = BTreeMap::new();
        for tool in tools {
            let (name, d) = tool_digest(tool)?;
            let key = name_key(&name).unwrap_or_else(|_| name.clone());
            if let Some(other) = keys.insert(key, name.clone()) {
                return Err(format!(
                    "the server lists tools {} and {}, which an agent cannot tell apart",
                    quoted_name(&other),
                    quoted_name(&name)
                ));
            }
            described.take(name, d, tool);
        }
        Ok(described)
    }

    /// Records `tool`, named `name` with digest `d`, and its findings.
    fn take(&mut self, name: String, d: [u8; 32], tool: &Value) {
        let found = inspect_tool(tool);
        if found.is_empty() {
            self.findings.remove(&name);
        } else {
            self.findings.insert(name.clone(), found);
        }
        self.tools.insert(name, d);
    }

    /// The tool checks' findings: each with the name of its tool.
    pub fn findings(&self) -> impl Iterator<Item = (&str, &Finding)> {
        self.findings
            .iter()
            .flat_map(|(tool, found)| found.iter().map(move |f| (tool.as_str(), f)))
    }

    /// The register frame's descriptor.
    #[must_use]
    pub fn descriptor(&self) -> McpDescriptor {
        // A BTreeMap iterates in name order, as the digest needs.
        let tools: Vec<ToolDigest> = self
            .tools
            .iter()
            .map(|(name, d)| ToolDigest {
                name: name.clone(),
                digest: *d,
            })
            .collect();
        let mut tools_digest = [0; 32];
        tools_digest.copy_from_slice(digest(&SHA256, &tools_digest_input(&tools)).as_ref());
        McpDescriptor {
            name: self.name.clone(),
            version: self.version.clone(),
            tools_digest,
            tools,
        }
    }

    /// Why `answer` differs from this server, if it does.
    fn differs(&self, asked: Asked, result: &Value) -> Option<String> {
        match asked {
            Asked::Identity => self.other_server(result),
            Asked::Tools => {
                let tools = result.get("tools").and_then(Value::as_array)?;
                tools.iter().find_map(|tool| self.changed_tool(tool))
            }
        }
    }

    fn other_server(&self, result: &Value) -> Option<String> {
        let (name, version) = server_info(result);
        (name != self.name || version != self.version).then(|| {
            format!(
                "the server is now {name} {version}, registered as {} {}",
                self.name, self.version
            )
        })
    }

    /// Why `tool` is not one of this server's, if it is not.
    fn changed_tool(&self, tool: &Value) -> Option<String> {
        let (name, d) = match tool_digest(tool) {
            Ok(found) => found,
            Err(e) => return Some(e),
        };
        match self.tools.get(&name) {
            Some(known) if *known == d => None,
            Some(_) => Some(format!("tool {name:?} changed since registration")),
            None => Some(format!("tool {name:?} is new since registration")),
        }
    }

    /// This server with what `result` says merged in.
    fn merged(&self, asked: Asked, result: &Value) -> Self {
        let mut next = self.clone();
        match asked {
            Asked::Identity => {
                let (name, version) = server_info(result);
                (next.name, next.version) = (name.to_owned(), version.to_owned());
            }
            Asked::Tools => {
                let tools = result.get("tools").and_then(Value::as_array);
                for tool in tools.into_iter().flatten() {
                    if let Ok((name, d)) = tool_digest(tool) {
                        next.take(name, d, tool);
                    }
                }
            }
        }
        next
    }
}

/// The server's name and version: `serverInfo` in an `initialize`
/// result, `_meta`'s in a `server/discover` one (MCP 2026-07-28).
pub(crate) fn server_info(result: &Value) -> (&str, &str) {
    let info = result.get("serverInfo").or_else(|| {
        result
            .get("_meta")
            .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
    });
    let field = |k| {
        info.and_then(|i| i.get(k))
            .and_then(Value::as_str)
            .unwrap_or("")
    };
    (field("name"), field("version"))
}

/// A tool's name and digest.
fn tool_digest(tool: &Value) -> Result<(String, [u8; 32]), String> {
    let name = tool
        .get("name")
        .and_then(Value::as_str)
        .ok_or("a tool without a name")?;
    // serde_json's map is ordered by key, so this text is canonical.
    let mut d = [0; 32];
    d.copy_from_slice(digest(&SHA256, tool.to_string().as_bytes()).as_ref());
    Ok((name.to_owned(), d))
}

/// The kinds of request the guard reads the answers of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Where the server names itself: `initialize`, or `server/discover`
    /// from MCP 2026-07-28 on.
    Identity,
    Tools,
}

/// The guarded requests among `messages`, by id.
pub(crate) fn asked(messages: &[Value]) -> Vec<(Value, Asked)> {
    messages
        .iter()
        .filter_map(|m| {
            let asked = match m.get("method").and_then(Value::as_str)? {
                "initialize" | "server/discover" => Asked::Identity,
                "tools/list" => Asked::Tools,
                _ => return None,
            };
            m.get("id")
                .filter(|id| !id.is_null())
                .map(|id| (id.clone(), asked))
        })
        .collect()
}

/// The registered server, shared by the guard and every connection.
/// Cloning is cheap.
#[derive(Debug, Clone)]
pub struct Pinned {
    inner: Arc<Inner>,
    /// The result checks (ADR 0020), when they are on.
    screen: Option<Arc<Screen>>,
}

#[derive(Debug)]
struct Inner {
    described: Mutex<Described>,
    on_change: OnChange,
    /// What the tool checks' findings do to a change taken under
    /// [`OnChange::Reregister`].
    checks: Checks,
    /// Bumped when the server changes under [`OnChange::Reregister`]:
    /// every connection registers again.
    generation: watch::Sender<u64>,
}

impl Pinned {
    /// Holds the connector to `described`. A change taken under
    /// [`OnChange::Reregister`] must pass [`Checks::default`]; see
    /// [`Pinned::with_checks`].
    #[must_use]
    pub fn new(described: Described, on_change: OnChange) -> Self {
        Self::with_checks(described, on_change, Checks::default())
    }

    /// Holds the connector to `described`; a change taken under
    /// [`OnChange::Reregister`] must pass `checks`.
    #[must_use]
    pub fn with_checks(described: Described, on_change: OnChange, checks: Checks) -> Self {
        Self {
            inner: Arc::new(Inner {
                described: Mutex::new(described),
                on_change,
                checks,
                generation: watch::Sender::new(0),
            }),
            screen: None,
        }
    }

    /// Runs `checks` on every `tools/call` result too (ADR 0020).
    #[must_use]
    pub fn with_results(mut self, checks: ResultChecks) -> Self {
        self.screen = Some(Arc::new(Screen::new(checks)));
        self
    }

    /// Every finding the result checks report or withhold a result for,
    /// with its detail; `None` when they are off. A subscriber that
    /// falls more than 256 findings behind misses the oldest.
    #[must_use]
    pub fn result_findings(&self) -> Option<broadcast::Receiver<ResultFinding>> {
        self.screen.as_ref().map(|s| s.subscribe())
    }

    /// The result checks, when they are on.
    pub(crate) fn screen(&self) -> Option<&Screen> {
        self.screen.as_deref()
    }

    /// `answers` to `requests` with every `tools/call` result the result
    /// checks withhold replaced by its error (ADR 0020); unchanged when
    /// they are off.
    #[must_use]
    pub fn screen_answers(&self, requests: &[Value], answers: Vec<Value>) -> Vec<Value> {
        self.screened(requests, answers).0
    }

    /// [`Pinned::screen_answers`], with the findings to report.
    pub(crate) fn screened(
        &self,
        requests: &[Value],
        answers: Vec<Value>,
    ) -> (Vec<Value>, Vec<tunnelward_mcp::inspect::Reported>) {
        let Some(screen) = self.screen() else {
            return (answers, Vec::new());
        };
        let verdicts = screen.verdicts(&results::calls(requests), &answers);
        (
            results::replace_all(answers, &verdicts.errors),
            verdicts.reported,
        )
    }

    /// The descriptor to register with now.
    #[must_use]
    pub fn descriptor(&self) -> McpDescriptor {
        self.lock().descriptor()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Described> {
        self.inner
            .described
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes that ask every connection to register again.
    pub(crate) fn changes(&self) -> watch::Receiver<u64> {
        self.inner.generation.subscribe()
    }

    /// The guard for a service of your own: checks `answers` to the
    /// `initialize` and `tools/list` requests among `requests`, as
    /// [`Forward::with_pinned`](crate::Forward::with_pinned) does.
    ///
    /// # Errors
    ///
    /// What changed: the answers must not reach the agent.
    pub fn check_exchange(&self, requests: &[Value], answers: &[Value]) -> Result<(), String> {
        self.check(&asked(requests), answers)
            .map_err(|stop| stop.why)
    }

    /// Checks the answers to the guarded requests `asked` among
    /// `answers`. On a change, under [`OnChange::Reregister`], takes it
    /// and asks for a new registration unless the tool checks refuse it;
    /// either way says what changed.
    pub(crate) fn check(&self, asked: &[(Value, Asked)], answers: &[Value]) -> Result<(), Stop> {
        for (id, what) in asked {
            let Some(result) = answers
                .iter()
                .find(|a| a.get("id") == Some(id))
                .and_then(|a| a.get("result"))
            else {
                continue;
            };
            let mut described = self.lock();
            if let Some(why) = described.differs(*what, result) {
                if self.inner.on_change == OnChange::Reregister {
                    let next = described.merged(*what, result);
                    if let Err(refused) = self.inner.checks.judge(&next) {
                        return Err(Stop {
                            why: format!("{why}, and {refused}"),
                            id: CHECKED_ID,
                        });
                    }
                    *described = next;
                    self.inner.generation.send_modify(|g| *g += 1);
                }
                return Err(Stop::changed(why));
            }
        }
        Ok(())
    }
}

/// The guard's JSON-RPC errors for `asked`: one, or a batch.
pub(crate) fn refusal(asked: &[(Value, Asked)], stop: &Stop, batch: bool) -> Value {
    let message = format!("tunnelward: {} (ADR 0017)", stop.why);
    let errors: Vec<Value> = asked
        .iter()
        .map(|(id, _)| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": CHANGED, "message": message, "data": { "tw_error": stop.id } },
            })
        })
        .collect();
    match (batch, errors.as_slice()) {
        (false, [one]) => one.clone(),
        _ => Value::Array(errors),
    }
}

/// The JSON-RPC messages in an answer: a JSON body, or the `data` of
/// each server-sent event.
pub(crate) fn answers(event_stream: bool, body: &[u8]) -> Vec<Value> {
    let parsed = |text: &str| match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(all)) => all,
        Ok(one) => vec![one],
        Err(_) => Vec::new(),
    };
    if !event_stream {
        return std::str::from_utf8(body).map(parsed).unwrap_or_default();
    }
    let text = String::from_utf8_lossy(body).replace("\r\n", "\n");
    text.split("\n\n")
        .map(|event| {
            event
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(str::trim_start)
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|data| !data.is_empty())
        .flat_map(|data| parsed(&data))
        .collect()
}

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
