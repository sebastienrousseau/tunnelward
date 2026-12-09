// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Finds entries in an audit log, newest first. The log is verified
//! first ([`crate::verify`]): a log whose chain or checkpoints fail is
//! refused, so a search never shows an entry as evidence that the log
//! cannot back. Each hit says whether a checkpoint signs it yet.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde_json::Value;

use crate::{Entry, RequestEntry, verify};

/// Hits returned when a query names no limit.
pub const DEFAULT_LIMIT: usize = 100;
/// The most hits one search returns.
pub const MAX_LIMIT: usize = 1_000;

/// What to look for. Every field that is set must match; a request
/// field set means only request entries match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Query {
    /// The request's id, exactly.
    pub request_id: Option<String>,
    /// `forwarded`, `refused` or `answered`.
    pub decision: Option<String>,
    /// A tool any of the request's calls, or its result findings, named.
    pub tool: Option<String>,
    /// The kind of a result finding, such as `instructions`.
    pub finding: Option<String>,
    /// The OAuth client, exactly.
    pub client_id: Option<String>,
    /// A path prefix.
    pub path: Option<String>,
    /// The refusal's error id, such as `TW-P001`.
    pub error: Option<String>,
    /// The lowest risk score.
    pub min_risk: Option<u8>,
    /// From this time on, in milliseconds since 1970.
    pub since: Option<u64>,
    /// Before this time, in milliseconds since 1970.
    pub until: Option<u64>,
    /// Hits to return: 0 means [`DEFAULT_LIMIT`], and more than
    /// [`MAX_LIMIT`] means [`MAX_LIMIT`].
    pub limit: usize,
}

impl Query {
    /// The limit the search applies.
    #[must_use]
    pub fn bounded_limit(&self) -> usize {
        match self.limit {
            0 => DEFAULT_LIMIT,
            n => n.min(MAX_LIMIT),
        }
    }

    fn wants_requests_only(&self) -> bool {
        self.request_id.is_some()
            || self.decision.is_some()
            || self.tool.is_some()
            || self.finding.is_some()
            || self.client_id.is_some()
            || self.path.is_some()
            || self.error.is_some()
            || self.min_risk.is_some()
    }

    fn matches_time(&self, time: u64) -> bool {
        self.since.is_none_or(|since| time >= since) && self.until.is_none_or(|until| time < until)
    }

    fn matches_request(&self, entry: &RequestEntry) -> bool {
        let checks = [
            same(self.request_id.as_deref(), Some(&entry.request_id)),
            same(self.decision.as_deref(), Some(&entry.decision)),
            same(self.client_id.as_deref(), entry.client_id.as_deref()),
            same(self.error.as_deref(), entry.error.as_deref()),
            self.path
                .as_deref()
                .is_none_or(|p| entry.path.starts_with(p)),
            self.min_risk
                .is_none_or(|min| entry.risk.is_some_and(|r| r >= min)),
            self.tool.as_deref().is_none_or(|t| calls_tool(entry, t)),
            (self.finding.as_deref())
                .is_none_or(|k| entry.result_findings.iter().any(|f| f.kind == k)),
        ];
        checks.into_iter().all(|ok| ok)
    }

    fn matches(&self, entry: &Entry, time: u64) -> bool {
        if !self.matches_time(time) {
            return false;
        }
        match entry {
            Entry::Request(request) => self.matches_request(request),
            _ => !self.wants_requests_only(),
        }
    }
}

/// One entry found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Hit {
    /// Its line's `seq`.
    pub seq: u64,
    /// When it was written, in milliseconds since 1970.
    pub time: u64,
    /// Whether a checkpoint signs it.
    pub signed: bool,
    /// The entry.
    pub entry: Entry,
}

/// What a search found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Found {
    /// The newest hits, newest first, at most the query's limit.
    pub hits: Vec<Hit>,
    /// Every entry that matched, beyond the limit too.
    pub matched: u64,
    /// The verification of the whole log.
    pub report: verify::Report,
}

/// Searches the log at `path`, checked against the checkpoint keys
/// `keys` (composite public keys).
///
/// # Errors
///
/// The log cannot be read, or it does not verify: the first failing
/// line is named.
pub fn search(path: &Path, keys: &[Vec<u8>], query: &Query) -> Result<Found, String> {
    let report = verified(path, keys)?;
    let mut found = collect(open(path)?, path, query, report.signed_through)?;
    found.report = report;
    Ok(found)
}

fn open(path: &Path) -> Result<BufReader<File>, String> {
    File::open(path)
        .map(BufReader::new)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The log's verification, or why it fails.
fn verified(path: &Path, keys: &[Vec<u8>]) -> Result<verify::Report, String> {
    let report =
        verify::verify(open(path)?, keys).map_err(|e| format!("{}: {e}", path.display()))?;
    match &report.problem {
        None => Ok(report),
        Some(problem) => Err(format!(
            "{} does not verify, so it is not searched: line {}: {}",
            path.display(),
            problem.line,
            problem.what
        )),
    }
}

/// The newest hits for `query` in `reader`; lines before `signed_through`
/// are signed.
fn collect(
    reader: impl BufRead,
    path: &Path,
    query: &Query,
    signed_through: Option<u64>,
) -> Result<Found, String> {
    let limit = query.bounded_limit();
    let mut hits = VecDeque::with_capacity(limit);
    let mut matched = 0;
    for line in reader.lines() {
        let line = line.map_err(|e| format!("{}: {e}", path.display()))?;
        let Some((seq, time, entry)) =
            parse(&line).filter(|(_, time, entry)| query.matches(entry, *time))
        else {
            continue;
        };
        matched += 1;
        if hits.len() == limit {
            hits.pop_front();
        }
        let signed = signed_through.is_some_and(|through| seq < through);
        hits.push_back(Hit {
            seq,
            time,
            signed,
            entry,
        });
    }
    Ok(Found {
        hits: hits.into_iter().rev().collect(),
        matched,
        report: verify::Report::default(),
    })
}

/// Whether `have` is `want`, when a value is wanted.
fn same(want: Option<&str>, have: Option<&str>) -> bool {
    want.is_none_or(|w| have == Some(w))
}

fn calls_tool(entry: &RequestEntry, tool: &str) -> bool {
    entry.calls.iter().any(|c| c.tool.as_deref() == Some(tool))
        || entry.result_findings.iter().any(|f| f.tool == tool)
}

/// An entry line's `seq`, `time` and entry; `None` for checkpoints, gaps
/// and kinds this version does not know.
fn parse(line: &str) -> Option<(u64, u64, Entry)> {
    let value: Value = serde_json::from_str(line).ok()?;
    let seq = value.get("seq")?.as_u64()?;
    let time = value.get("time")?.as_u64()?;
    let entry = serde_json::from_value(value).ok()?;
    Some((seq, time, entry))
}
