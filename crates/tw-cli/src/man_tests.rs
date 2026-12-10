// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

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
