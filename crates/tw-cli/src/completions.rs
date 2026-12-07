// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Shell completions, from the help text ([`crate::man::Usage`]):
//! `tunnelward completions bash|zsh|fish|powershell`.
//!
//! Each script completes the command in the first position, a
//! subcommand or a flag of that command after it, and files otherwise.
//! The words come from the help text alone, so a command added there is
//! completed with no change here.

use crate::man::{Entry, Usage};

/// What to complete after one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Words {
    /// The command.
    pub(crate) name: String,
    /// The first line of its help, for shells that show one.
    pub(crate) summary: String,
    /// Its subcommands and flags, in help order.
    pub(crate) after: Vec<String>,
}

/// The shells a script can be written for.
pub(crate) const SHELLS: [&str; 4] = ["bash", "zsh", "fish", "powershell"];

/// Adds `entry`'s subcommand and flags to `after`, each once.
fn add_words(after: &mut Vec<String>, entry: &Entry) {
    for word in entry.subcommand().into_iter().chain(entry.flags()) {
        if !after.iter().any(|w| w == word) {
            after.push(word.to_owned());
        }
    }
}

/// Every command with the words that may follow it, in help order.
pub(crate) fn words(usage: &Usage) -> Vec<Words> {
    let mut all: Vec<Words> = Vec::new();
    for entry in &usage.commands {
        if let Some(known) = all.iter_mut().find(|w| w.name == entry.name()) {
            add_words(&mut known.after, entry);
        } else {
            let mut new = Words {
                name: entry.name().to_owned(),
                summary: entry.help.first().cloned().unwrap_or_default(),
                after: Vec::new(),
            };
            add_words(&mut new.after, entry);
            all.push(new);
        }
    }
    all
}

/// The global options' long and short forms.
fn options(usage: &Usage) -> Vec<String> {
    usage
        .options
        .iter()
        .flat_map(|o: &Entry| o.synopsis.split(", ").map(str::to_owned))
        .collect()
}

/// The commands and global options, for the first position.
fn first(usage: &Usage) -> Vec<String> {
    let mut first: Vec<String> = words(usage).into_iter().map(|w| w.name).collect();
    first.extend(options(usage));
    first
}

fn bash(usage: &Usage) -> String {
    let mut lines = vec![
        "# bash completion for tunnelward".to_owned(),
        "_tunnelward() {".to_owned(),
        "  local cur=${COMP_WORDS[COMP_CWORD]} words=".to_owned(),
        "  if ((COMP_CWORD == 1)); then".to_owned(),
        format!("    words=\"{}\"", first(usage).join(" ")),
        "  else".to_owned(),
        "    case ${COMP_WORDS[1]} in".to_owned(),
    ];
    for w in words(usage).iter().filter(|w| !w.after.is_empty()) {
        lines.push(format!(
            "      {}) words=\"{}\" ;;",
            w.name,
            w.after.join(" ")
        ));
    }
    lines.extend(
        [
            "    esac",
            "  fi",
            "  COMPREPLY=($(compgen -W \"$words\" -- \"$cur\"))",
            "}",
            "complete -o default -F _tunnelward tunnelward",
        ]
        .map(str::to_owned),
    );
    lines.join("\n") + "\n"
}

fn zsh(usage: &Usage) -> String {
    let mut lines = vec![
        "#compdef tunnelward".to_owned(),
        "_tunnelward() {".to_owned(),
        "  if ((CURRENT == 2)); then".to_owned(),
        format!("    compadd -- {}", first(usage).join(" ")),
        "    return".to_owned(),
        "  fi".to_owned(),
        "  case $words[2] in".to_owned(),
    ];
    for w in words(usage).iter().filter(|w| !w.after.is_empty()) {
        lines.push(format!(
            "    {}) compadd -- {} ;;",
            w.name,
            w.after.join(" ")
        ));
    }
    lines.extend(["  esac", "  _files", "}", "_tunnelward \"$@\""].map(str::to_owned));
    lines.join("\n") + "\n"
}

/// `text` inside single quotes in fish or PowerShell.
fn quoted(text: &str, escape: &str) -> String {
    format!("'{}'", text.replace('\'', escape))
}

/// The fish lines for one command's words.
fn fish_command(w: &Words) -> Vec<String> {
    let mut lines = vec![format!(
        "complete -c tunnelward -f -n __fish_use_subcommand -a {} -d {}",
        w.name,
        quoted(&w.summary, "\\'")
    )];
    let seen = format!("-n '__fish_seen_subcommand_from {}'", w.name);
    let subs: Vec<&str> = w
        .after
        .iter()
        .filter(|a| !a.starts_with("--"))
        .map(String::as_str)
        .collect();
    if !subs.is_empty() {
        lines.push(format!(
            "complete -c tunnelward {seen} -a '{}'",
            subs.join(" ")
        ));
    }
    for flag in w.after.iter().filter_map(|a| a.strip_prefix("--")) {
        lines.push(format!("complete -c tunnelward {seen} -l {flag}"));
    }
    lines
}

fn fish(usage: &Usage) -> String {
    let mut lines = vec!["# fish completion for tunnelward".to_owned()];
    for option in &usage.options {
        let mut line = "complete -c tunnelward -n __fish_use_subcommand".to_owned();
        for form in option.synopsis.split(", ") {
            if let Some(long) = form.strip_prefix("--") {
                line.push_str(" -l ");
                line.push_str(long);
            } else if let Some(short) = form.strip_prefix('-') {
                line.push_str(" -s ");
                line.push_str(short);
            }
        }
        lines.push(line);
    }
    lines.extend(words(usage).iter().flat_map(fish_command));
    lines.join("\n") + "\n"
}

fn powershell(usage: &Usage) -> String {
    let list = |items: &[String]| {
        items
            .iter()
            .map(|i| quoted(i, "''"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut lines = vec![
        "# PowerShell completion for tunnelward".to_owned(),
        "Register-ArgumentCompleter -Native -CommandName tunnelward -ScriptBlock {".to_owned(),
        "  param($wordToComplete, $commandAst, $cursorPosition)".to_owned(),
        "  $table = @{".to_owned(),
        format!("    '' = @({})", list(&first(usage))),
    ];
    for w in words(usage).iter().filter(|w| !w.after.is_empty()) {
        lines.push(format!(
            "    {} = @({})",
            quoted(&w.name, "''"),
            list(&w.after)
        ));
    }
    lines.extend(
        [
            "  }",
            "  $typed = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.ToString() })",
            "  $done = if ($wordToComplete) { $typed.Count - 1 } else { $typed.Count }",
            "  $key = if ($done -ge 1) { $typed[0] } else { '' }",
            "  @($table[$key]) | Where-Object { $_ -and $_ -like \"$wordToComplete*\" } | ForEach-Object {",
            "    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)",
            "  }",
            "}",
        ]
        .map(str::to_owned),
    );
    lines.join("\n") + "\n"
}

/// The completion script for `shell`, or `None` for a shell not in [`SHELLS`].
pub(crate) fn script(usage: &Usage, shell: &str) -> Option<String> {
    match shell {
        "bash" => Some(bash(usage)),
        "zsh" => Some(zsh(usage)),
        "fish" => Some(fish(usage)),
        "powershell" => Some(powershell(usage)),
        _ => None,
    }
}

/// `tunnelward completions <shell>`: the script for the running binary.
pub(crate) fn command(args: &[String]) -> Result<(), crate::Outcome> {
    let usage = || {
        crate::args::UsageError(format!(
            "usage: tunnelward completions <{}>",
            SHELLS.join("|")
        ))
    };
    let [shell] = args else {
        return Err(usage().into());
    };
    let script = script(&Usage::parse(crate::USAGE), shell).ok_or_else(usage)?;
    print!("{script}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real() -> Usage {
        Usage::parse(crate::USAGE)
    }

    #[test]
    fn commands_collect_their_subcommands_and_flags() {
        let all = words(&real());
        let audit = all.iter().find(|w| w.name == "audit").unwrap();
        for word in ["keygen", "verify", "export", "--out", "--key"] {
            assert!(audit.after.iter().any(|w| w == word), "audit {word}");
        }
        let names: Vec<&str> = all.iter().map(|w| w.name.as_str()).collect();
        let mut unique = names.clone();
        unique.dedup();
        assert_eq!(names, unique, "each command once");
        let dev = all.iter().find(|w| w.name == "dev").unwrap();
        assert!(
            dev.after.iter().all(|w| w.starts_with("--")),
            "dev has no subcommand"
        );
    }

    #[test]
    fn every_shell_names_every_command() {
        let usage = real();
        for shell in SHELLS {
            let script = script(&usage, shell).unwrap();
            for w in words(&usage) {
                assert!(script.contains(&w.name), "{shell}: {}", w.name);
            }
            let version = if shell == "fish" {
                "-l version"
            } else {
                "--version"
            };
            assert!(script.contains(version), "{shell}");
        }
        assert_eq!(script(&usage, "tcsh"), None);
    }

    #[test]
    fn quotes_cannot_end_a_string_early() {
        assert_eq!(quoted("it's", "\\'"), "'it\\'s'");
        assert_eq!(quoted("it's", "''"), "'it''s'");
    }
}
