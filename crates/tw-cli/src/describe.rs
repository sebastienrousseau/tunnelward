// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `[register.describe]` in a connector's file: report the MCP server
//! and guard its tools (ADR 0017), and check them (ADR 0019).
//!
//! ```toml
//! [register.describe]
//! path = "/mcp"                 # the HTTP endpoint (stdio: unused)
//! on_change = "block"           # or "reregister"
//!
//! [register.describe.checks]    # optional: what each kind of finding
//! hidden_unicode = "refuse"     # does, "refuse", "report" or "allow";
//! instructions = "refuse"       # these are the defaults
//! encoded = "refuse"
//! urls = "report"
//! names = "refuse"
//! unreadable = "refuse"
//!
//! [register.describe.results]   # optional: the same checks on every
//! enabled = true                # tools/call result (ADR 0020); these
//! max_bytes = 1048576           # are the defaults, and the kinds left
//! hidden_unicode = "refuse"     # out are "allow"
//! instructions = "refuse"
//! encoded = "report"
//! unreadable = "report"
//! ```

use serde::Deserialize;
use tunnelward_connector::{
    Action, Checks, DEFAULT_MAX_RESULT, Described, OnChange, ResultChecks, StdioBridge,
};
use tunnelward_mcp::inspect::Kind;

/// `[register.describe]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DescribePart {
    #[serde(default = "mcp_path")]
    path: String,
    #[serde(default)]
    on_change: OnChangePart,
    #[serde(default)]
    checks: ChecksPart,
    #[serde(default)]
    results: ResultsPart,
}

fn mcp_path() -> String {
    "/mcp".into()
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum OnChangePart {
    #[default]
    Block,
    Reregister,
}

/// `[register.describe.checks]`: an action per kind; a kind left out
/// keeps its default.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChecksPart {
    hidden_unicode: Option<ActionPart>,
    instructions: Option<ActionPart>,
    encoded: Option<ActionPart>,
    urls: Option<ActionPart>,
    names: Option<ActionPart>,
    unreadable: Option<ActionPart>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ActionPart {
    Refuse,
    Report,
    Allow,
}

/// `[register.describe.results]`: whether the result checks run, the
/// most bytes of an answer they read, and an action per kind.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultsPart {
    enabled: Option<bool>,
    max_bytes: Option<usize>,
    hidden_unicode: Option<ActionPart>,
    instructions: Option<ActionPart>,
    encoded: Option<ActionPart>,
    urls: Option<ActionPart>,
    names: Option<ActionPart>,
    unreadable: Option<ActionPart>,
}

type KindParts = [(Kind, Option<ActionPart>); 6];

/// `base` with every kind set in `parts`.
fn apply(mut base: Checks, parts: KindParts) -> Checks {
    for (kind, part) in parts {
        if let Some(part) = part {
            base.set(kind, part.action());
        }
    }
    base
}

impl ChecksPart {
    fn checks(&self) -> Checks {
        apply(
            Checks::default(),
            [
                (Kind::HiddenUnicode, self.hidden_unicode),
                (Kind::Instruction, self.instructions),
                (Kind::Encoded, self.encoded),
                (Kind::Url, self.urls),
                (Kind::Name, self.names),
                (Kind::Unreadable, self.unreadable),
            ],
        )
    }
}

impl ResultsPart {
    /// The result checks, or `None` when they are off.
    fn results(&self, problems: &mut Vec<String>) -> Option<ResultChecks> {
        if self.max_bytes == Some(0) {
            problems.push("[register.describe.results] max_bytes: give at least 1".into());
        }
        let checks = apply(
            Checks::for_results(),
            [
                (Kind::HiddenUnicode, self.hidden_unicode),
                (Kind::Instruction, self.instructions),
                (Kind::Encoded, self.encoded),
                (Kind::Url, self.urls),
                (Kind::Name, self.names),
                (Kind::Unreadable, self.unreadable),
            ],
        );
        let max = self.max_bytes.unwrap_or(DEFAULT_MAX_RESULT);
        self.enabled
            .unwrap_or(true)
            .then(|| ResultChecks::new(checks, max))
    }
}

impl ActionPart {
    const fn action(self) -> Action {
        match self {
            Self::Refuse => Action::Refuse,
            Self::Report => Action::Report,
            Self::Allow => Action::Allow,
        }
    }
}

/// How to describe the server: the HTTP path, what a change does, and
/// what the tool checks' findings do.
#[derive(Debug, Clone)]
pub(crate) struct Describe {
    pub(crate) path: String,
    pub(crate) on_change: OnChange,
    pub(crate) checks: Checks,
    /// The result checks (ADR 0020), `None` when they are off.
    pub(crate) results: Option<ResultChecks>,
}

/// `part` checked, its problems added to `problems`.
pub(crate) fn describe(part: &DescribePart, problems: &mut Vec<String>) -> Describe {
    if !part.path.starts_with('/') {
        problems.push(format!(
            "[register.describe] path {:?}: give a path starting with /",
            part.path
        ));
    }
    let on_change = match part.on_change {
        OnChangePart::Block => OnChange::Block,
        OnChangePart::Reregister => OnChange::Reregister,
    };
    Describe {
        path: part.path.clone(),
        on_change,
        checks: part.checks.checks(),
        results: part.results.results(problems),
    }
}

/// What the server says it is, asked before the first registration,
/// with its tools checked: a finding the checks refuse stops the
/// connector; one they report is printed.
pub(crate) async fn described(
    backend: &crate::backend::Backend,
    describe: &Describe,
    credential: Option<&tunnelward_connector::Credential>,
) -> Result<Described, String> {
    let described = match backend {
        crate::backend::Backend::Http(target) => {
            crate::connector::forward(target.clone(), None, credential)
                .describe(&describe.path)
                .await
        }
        crate::backend::Backend::Stdio(stdio) => StdioBridge::new(stdio.clone()).describe().await,
    }
    .map_err(|e| format!("[register.describe]: {e}"))?;
    let d = described.descriptor();
    println!("tunnelward connector: serving {} {}", d.name, d.version);
    let reported = describe
        .checks
        .judge(&described)
        .map_err(|refused| format!("[register.describe] TW-C010: {refused}"))?;
    for found in reported {
        eprintln!("tunnelward connector: warning: {found} (ADR 0019)");
    }
    Ok(described)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Describe {
        let part: DescribePart = toml::from_str(text).expect("parses");
        let mut problems = Vec::new();
        let d = describe(&part, &mut problems);
        assert_eq!(problems, Vec::<String>::new());
        d
    }

    #[test]
    fn the_checks_default_to_refusing_all_but_links() {
        let d = parsed("");
        assert_eq!(d.path, "/mcp");
        assert_eq!(d.checks, Checks::default());
        assert_eq!(d.checks.action(Kind::Url), Action::Report);
        assert_eq!(d.checks.action(Kind::Instruction), Action::Refuse);
    }

    #[test]
    fn each_kind_can_be_set() {
        let d = parsed(
            "[checks]\nurls = \"allow\"\ninstructions = \"report\"\nhidden_unicode = \"refuse\"",
        );
        assert_eq!(d.checks.action(Kind::Url), Action::Allow);
        assert_eq!(d.checks.action(Kind::Instruction), Action::Report);
        assert_eq!(d.checks.action(Kind::Encoded), Action::Refuse);
    }

    #[test]
    fn the_result_checks_are_on_with_their_own_defaults() {
        let d = parsed("");
        assert_eq!(d.results, Some(ResultChecks::default()));
        let r = parsed("[results]\nmax_bytes = 4096\nurls = \"report\"\nencoded = \"refuse\"");
        let r = r.results.expect("on");
        assert_eq!(r.max_bytes(), 4096);
        assert_eq!(r.checks().action(Kind::Url), Action::Report);
        assert_eq!(r.checks().action(Kind::Encoded), Action::Refuse);
        assert_eq!(r.checks().action(Kind::Instruction), Action::Refuse);
        assert_eq!(r.checks().action(Kind::Name), Action::Allow);
        assert_eq!(parsed("[results]\nenabled = false").results, None);
    }

    #[test]
    fn a_zero_result_limit_or_unknown_key_is_refused() {
        let part: DescribePart = toml::from_str("[results]\nmax_bytes = 0").expect("parses");
        let mut problems = Vec::new();
        let _ = describe(&part, &mut problems);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(toml::from_str::<DescribePart>("[results]\nlimit = 1").is_err());
    }

    #[test]
    fn an_unknown_kind_or_action_is_refused() {
        assert!(toml::from_str::<DescribePart>("[checks]\nlinks = \"allow\"").is_err());
        assert!(toml::from_str::<DescribePart>("[checks]\nurls = \"warn\"").is_err());
    }
}
