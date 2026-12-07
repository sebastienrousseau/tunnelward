// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The manual page, from the help text (`USAGE` in `main.rs`), which is
//! the one description of the command line: `tunnelward man` writes it as
//! roff, and [`crate::completions`] reads the same [`Usage`].
//!
//! The help text has a fixed shape, which [`Usage::parse`] relies on and
//! its tests check: a `Usage:` line, a description, then `Commands:` and
//! `Options:` sections whose entries start at two spaces, continue their
//! synopsis at six and explain themselves at seventeen, and a last line.

/// One command or option: what is typed, and what it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// What is typed, on one line.
    pub(crate) synopsis: String,
    /// What it does, one line of the help text per item.
    pub(crate) help: Vec<String>,
}

impl Entry {
    /// The command's name, the synopsis's first word.
    pub(crate) fn name(&self) -> &str {
        self.synopsis.split_whitespace().next().unwrap_or_default()
    }

    /// The subcommand, when the second word is a plain word.
    pub(crate) fn subcommand(&self) -> Option<&str> {
        self.synopsis
            .split_whitespace()
            .nth(1)
            .filter(|w| w.bytes().all(|b| b.is_ascii_lowercase()))
    }

    /// Every `--flag` the synopsis names, in order, without repeats.
    pub(crate) fn flags(&self) -> Vec<&str> {
        let mut flags: Vec<&str> = Vec::new();
        for word in self
            .synopsis
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        {
            if word.starts_with("--") && word.len() > 2 && !flags.contains(&word) {
                flags.push(word);
            }
        }
        flags
    }
}

/// The help text, in parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Usage {
    /// The paragraph under the `Usage:` line.
    pub(crate) description: Vec<String>,
    /// The commands, in the order the help lists them.
    pub(crate) commands: Vec<Entry>,
    /// The options.
    pub(crate) options: Vec<Entry>,
    /// The last line.
    pub(crate) footer: String,
}

/// Which part of the help text a line is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Head,
    Commands,
    Options,
    Tail,
}

/// Adds `line`, from the `Commands:` or `Options:` section, to `entries`.
fn add_line(entries: &mut Vec<Entry>, line: &str) {
    let indent = line.len() - line.trim_start().len();
    let text = line.trim();
    match (indent, entries.last_mut()) {
        (2, _) => {
            // An option keeps its help on the same line, after a gap.
            let (synopsis, help) = text.split_once("  ").unwrap_or((text, ""));
            entries.push(Entry {
                synopsis: synopsis.trim().to_owned(),
                help: [help.trim()]
                    .into_iter()
                    .filter(|h| !h.is_empty())
                    .map(str::to_owned)
                    .collect(),
            });
        }
        (6, Some(entry)) => {
            entry.synopsis.push(' ');
            entry.synopsis.push_str(text);
        }
        (_, Some(entry)) => entry.help.push(text.to_owned()),
        (_, None) => {}
    }
}

/// The part `line` starts, or `part` when it starts none.
fn next_part(part: Part, line: &str) -> Part {
    match line {
        "Commands:" => Part::Commands,
        "Options:" => Part::Options,
        "" if part == Part::Options => Part::Tail,
        _ => part,
    }
}

impl Usage {
    /// The parts of `text`, a help text of the shape described above.
    pub(crate) fn parse(text: &str) -> Self {
        let mut usage = Self {
            description: Vec::new(),
            commands: Vec::new(),
            options: Vec::new(),
            footer: String::new(),
        };
        let mut part = Part::Head;
        for line in text.lines() {
            part = next_part(part, line);
            let heading = line.ends_with(':') && !line.starts_with(' ');
            if !line.is_empty() && !heading {
                usage.add(part, line);
            }
        }
        usage
    }

    /// Adds `line`, a line of `part` with text, to the parts.
    fn add(&mut self, part: Part, line: &str) {
        match part {
            Part::Head if !line.starts_with("Usage:") => self.description.push(line.to_owned()),
            Part::Head => {}
            Part::Commands => add_line(&mut self.commands, line),
            Part::Options => add_line(&mut self.options, line),
            Part::Tail => line.clone_into(&mut self.footer),
        }
    }
}

/// `tunnelward man`: the page for the running binary's help text.
pub(crate) fn command(args: &[String]) -> Result<(), crate::Outcome> {
    if !args.is_empty() {
        return Err(crate::args::UsageError("usage: tunnelward man".into()).into());
    }
    print!(
        "{}",
        page(&Usage::parse(crate::USAGE), env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}

/// `text` safe as roff text: backslashes escaped, hyphens kept as
/// hyphens (so a copied `--flag` works), and no line taken as a request.
fn roff(text: &str) -> String {
    let escaped = text.replace('\\', "\\e").replace('-', "\\-");
    if escaped.starts_with('.') || escaped.starts_with('\'') {
        format!("\\&{escaped}")
    } else {
        escaped
    }
}

/// The entries as a roff tagged list.
fn tagged(out: &mut String, entries: &[Entry]) {
    for entry in entries {
        out.push_str(".TP\n.B ");
        out.push_str(&roff(&entry.synopsis));
        out.push('\n');
        for line in &entry.help {
            out.push_str(&roff(line));
            out.push('\n');
        }
    }
}

/// The manual page for `usage`, as roff (`man 7 man`), for `version`.
pub(crate) fn page(usage: &Usage, version: &str) -> String {
    let summary = usage.description.join(" ");
    let name = summary
        .split_once(". ")
        .map_or(summary.as_str(), |(first, _)| first)
        .trim_end_matches('.');
    let name = name
        .strip_prefix("Tunnelward lets ")
        .map_or_else(|| name.to_owned(), |rest| format!("let {rest}"));
    let mut out = format!(
        ".TH TUNNELWARD 1 \"\" \"tunnelward {version}\" \"User Commands\"\n\
         .SH NAME\ntunnelward \\- {}\n\
         .SH SYNOPSIS\n.B tunnelward\n.I COMMAND\n.RI [ OPTIONS ]\n\
         .SH DESCRIPTION\n",
        roff(&name)
    );
    for line in &usage.description {
        out.push_str(&roff(line));
        out.push('\n');
    }
    out.push_str(".SH COMMANDS\n");
    tagged(&mut out, &usage.commands);
    out.push_str(".SH OPTIONS\n");
    tagged(&mut out, &usage.options);
    out.push_str(".SH SEE ALSO\n");
    out.push_str(&roff(&usage.footer));
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
Usage: tool <COMMAND> [OPTIONS]

Tunnelward lets a tool do things. It has two commands.

Commands:
  dev --to <url> [--listen <addr>]
      [--audit <key>]
                 Run it in front of <url>.
                 Defaults: --listen 127.0.0.1:8000
  audit verify --key <file.pub>[,<file.pub>...] <log>
                 Check \\a log

Options:
  -h, --help     Print this help
  -V, --version  Print the version

Errors are explained at https://example.org/errors
";

    #[test]
    fn the_help_text_splits_into_its_parts() {
        let usage = Usage::parse(SAMPLE);
        assert_eq!(
            usage.description,
            ["Tunnelward lets a tool do things. It has two commands."]
        );
        assert_eq!(usage.commands.len(), 2);
        let dev = &usage.commands[0];
        assert_eq!(
            dev.synopsis,
            "dev --to <url> [--listen <addr>] [--audit <key>]"
        );
        assert_eq!(dev.help.len(), 2);
        assert_eq!(dev.name(), "dev");
        assert_eq!(dev.subcommand(), None);
        assert_eq!(dev.flags(), ["--to", "--listen", "--audit"]);
        let audit = &usage.commands[1];
        assert_eq!(audit.subcommand(), Some("verify"));
        assert_eq!(audit.flags(), ["--key"]);
        assert_eq!(usage.options[1].synopsis, "-V, --version");
        assert_eq!(usage.options[1].help, ["Print the version"]);
        assert_eq!(
            usage.footer,
            "Errors are explained at https://example.org/errors"
        );
    }

    #[test]
    fn the_page_is_roff_with_every_entry_escaped() {
        let page = page(&Usage::parse(SAMPLE), "1.2.3");
        assert!(page.starts_with(".TH TUNNELWARD 1 \"\" \"tunnelward 1.2.3\""));
        assert!(page.contains("tunnelward \\- let a tool do things\n"));
        assert!(page.contains(".B dev \\-\\-to <url> [\\-\\-listen <addr>] [\\-\\-audit <key>]\n"));
        assert!(page.contains("Check \\ea log\n"), "a backslash is escaped");
        assert_eq!(page.matches(".TP\n").count(), 4);
        assert!(page.lines().skip(1).all(|l| !l.starts_with('.')
            || l.starts_with(".TP")
            || l.starts_with(".B ")
            || l.starts_with(".SH ")
            || l.starts_with(".I ")
            || l.starts_with(".RI ")));
    }

    #[test]
    fn a_line_cannot_become_a_request() {
        assert_eq!(roff(".exit"), "\\&.exit");
        assert_eq!(roff("'quote"), "\\&'quote");
    }

    #[test]
    fn the_real_help_text_lists_every_command_dispatched() {
        let usage = Usage::parse(crate::USAGE);
        let listed: Vec<&str> = usage.commands.iter().map(Entry::name).collect();
        for (names, _) in crate::COMMANDS {
            for name in names.iter().filter(|n| !n.starts_with('-')) {
                assert!(
                    listed.contains(name),
                    "{name} is dispatched but not in the help"
                );
            }
        }
        for name in &listed {
            assert!(
                crate::COMMANDS
                    .iter()
                    .any(|(names, _)| names.contains(name)),
                "{name} is in the help but not dispatched"
            );
        }
        assert!(
            usage.commands.iter().all(|c| !c.help.is_empty()),
            "every command explains itself"
        );
        assert_eq!(usage.options.len(), 2);
        assert!(usage.footer.starts_with("Errors are explained at"));
    }
}
