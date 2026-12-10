// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Black-box tests of the `tunnelward` binary's argument handling.

use std::io;
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run(args: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_tunnelward"))
        .args(args)
        .output()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn version_prints_name_and_workspace_version() -> TestResult {
    for flag in ["--version", "-V"] {
        let out = run(&[flag])?;
        assert!(out.status.success(), "{flag} exits 0");
        assert_eq!(
            stdout(&out),
            format!("tunnelward {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
    Ok(())
}

#[test]
fn help_and_no_arguments_print_usage() -> TestResult {
    for args in [&["--help"][..], &["-h"][..], &[][..]] {
        let out = run(args)?;
        assert!(out.status.success(), "{args:?} exits 0");
        assert!(stdout(&out).starts_with("Usage: tunnelward"), "{args:?}");
    }
    Ok(())
}

#[test]
fn unknown_argument_fails_with_usage_error() -> TestResult {
    let out = run(&["--bogus"])?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unexpected argument '--bogus'"), "{err}");
    Ok(())
}

#[test]
fn a_commands_help_prints_usage() -> TestResult {
    for args in [
        &["dev", "--help"][..],
        &["gateway", "-h"][..],
        &["audit", "verify", "--help"][..],
    ] {
        let out = run(args)?;
        assert!(out.status.success(), "{args:?} exits 0");
        assert!(stdout(&out).starts_with("Usage: tunnelward"), "{args:?}");
    }
    Ok(())
}

#[test]
fn a_command_missing_what_it_needs_is_a_usage_error() -> TestResult {
    let providers = "usage: tunnelward providers keygen|build|sign";
    let policy = "usage: tunnelward policy test --policy <file> <cases>";
    let receipt = "usage: tunnelward receipt verify --key <file.pub> <receipt>";
    for (args, wanted) in [
        (&["gateway"][..], "gateway needs '--config <file>'"),
        (&["connector"][..], "connector needs '--config <file>'"),
        (&["config"][..], "usage: tunnelward config check <file>"),
        (
            &["config", "lint", "x"][..],
            "unknown config command 'lint'",
        ),
        (&["providers"][..], providers),
        (&["providers", "build"][..], providers),
        (&["enrol"][..], "usage: tunnelward enrol ca|token|revoke"),
        (&["policy", "test", "cases.json"][..], policy),
        (&["policy", "run", "--policy", "p", "c"][..], policy),
        (&["receipt", "verify", "r"][..], receipt),
        (&["receipt", "check", "--key", "k", "r"][..], receipt),
        (&["attest", "verify"][..], "usage: tunnelward attest verify"),
        (
            &["attest", "check", "--key", "k", "b"][..],
            "usage: tunnelward attest verify",
        ),
    ] {
        let out = run(args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(wanted), "{args:?}: {err}");
    }
    Ok(())
}
