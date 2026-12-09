// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the connector does with the tool checks' findings (ADR 0019).
//!
//! The connector checks every tool its server lists, at start and on
//! every change it takes with [`OnChange::Reregister`](crate::OnChange):
//! [`tunnelward_mcp::inspect`] finds, [`Checks`] decides. A finding of a
//! kind set to [`Action::Refuse`] keeps the server from being
//! registered (at start) or keeps the change from being taken; one set
//! to [`Action::Report`] is reported and allowed; [`Action::Allow`]
//! ignores the kind.

use std::fmt;

use tunnelward_mcp::inspect::{Finding, Kind};

use crate::Described;

/// What a finding of one kind does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// The tools are refused.
    Refuse,
    /// The finding is reported; the tools are allowed.
    Report,
    /// The finding is ignored.
    Allow,
}

/// One action per [`Kind`].
///
/// The default refuses everything but links, which are reported: a link
/// in a description is often documentation, and a reviewer can decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checks {
    actions: [Action; Kind::ALL.len()],
}

impl Default for Checks {
    fn default() -> Self {
        let mut checks = Self {
            actions: [Action::Refuse; Kind::ALL.len()],
        };
        checks.set(Kind::Url, Action::Report);
        checks
    }
}

impl Checks {
    /// Every kind allowed: no check has any effect.
    #[must_use]
    pub const fn off() -> Self {
        Self {
            actions: [Action::Allow; Kind::ALL.len()],
        }
    }

    /// The default for `tools/call` results (ADR 0020): withhold a
    /// result with hidden Unicode or text addressed to the model, report
    /// encoded or unreadable text, and ignore links and names. Results
    /// are data from anywhere, where links and encoded tokens are
    /// common; see `docs/tool-checks.md` for the measured rates.
    #[must_use]
    pub fn for_results() -> Self {
        let mut checks = Self::off();
        checks.set(Kind::HiddenUnicode, Action::Refuse);
        checks.set(Kind::Instruction, Action::Refuse);
        checks.set(Kind::Encoded, Action::Report);
        checks.set(Kind::Unreadable, Action::Report);
        checks
    }

    /// Sets what a finding of `kind` does.
    pub fn set(&mut self, kind: Kind, action: Action) {
        if let Some(i) = index(kind) {
            self.actions[i] = action;
        }
    }

    /// What a finding of `kind` does.
    #[must_use]
    pub fn action(&self, kind: Kind) -> Action {
        index(kind).map_or(Action::Refuse, |i| self.actions[i])
    }

    /// `described`'s findings judged: the ones to report.
    ///
    /// # Errors
    ///
    /// The refusal, naming every finding that refuses the tools.
    pub fn judge(&self, described: &Described) -> Result<Vec<ToolFinding>, Refused> {
        let mut refused = Vec::new();
        let mut reported = Vec::new();
        for (tool, finding) in described.findings() {
            let found = ToolFinding {
                tool: tool.to_owned(),
                finding: finding.clone(),
            };
            match self.action(finding.kind) {
                Action::Refuse => refused.push(found),
                Action::Report => reported.push(found),
                Action::Allow => {}
            }
        }
        if refused.is_empty() {
            Ok(reported)
        } else {
            Err(Refused(refused))
        }
    }
}

fn index(kind: Kind) -> Option<usize> {
    Kind::ALL.iter().position(|k| *k == kind)
}

/// A finding in one tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolFinding {
    /// The tool's name, as the server gave it.
    pub tool: String,
    /// What was found.
    pub finding: Finding,
}

impl fmt::Display for ToolFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tool = tunnelward_mcp::inspect::quoted_name(&self.tool);
        write!(f, "tool {tool}: {}", self.finding)
    }
}

/// The findings that refuse a server's tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub Vec<ToolFinding>);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0.len();
        let s = if n == 1 { "" } else { "s" };
        write!(f, "the tool checks refused {n} finding{s} (ADR 0019)")?;
        for found in &self.0 {
            write!(f, "; {found}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Refused {}
