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
//! ```

use serde::Deserialize;
use tunnelward_connector::{Action, Checks, Described, OnChange, StdioBridge};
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

impl ChecksPart {
    fn checks(&self) -> Checks {
        let mut checks = Checks::default();
        let set = [
            (Kind::HiddenUnicode, self.hidden_unicode),
            (Kind::Instruction, self.instructions),
            (Kind::Encoded, self.encoded),
            (Kind::Url, self.urls),
            (Kind::Name, self.names),
            (Kind::Unreadable, self.unreadable),
        ];
        for (kind, part) in set {
            if let Some(part) = part {
                checks.set(kind, part.action());
            }
        }
        checks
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
    }
}

/// What the server says it is, asked before the first registration,
/// with its tools checked: a finding the checks refuse stops the
/// connector; one they report is printed.
pub(crate) async fn described(
    backend: &crate::backend::Backend,
    describe: &Describe,
) -> Result<Described, String> {
    let described = match backend {
        crate::backend::Backend::Http(target) => {
            crate::connector::forward(target.clone(), None)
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
    fn an_unknown_kind_or_action_is_refused() {
        assert!(toml::from_str::<DescribePart>("[checks]\nlinks = \"allow\"").is_err());
        assert!(toml::from_str::<DescribePart>("[checks]\nurls = \"warn\"").is_err());
    }
}
