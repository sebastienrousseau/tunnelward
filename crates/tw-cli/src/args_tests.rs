// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn flags_and_positionals_parse() -> Result<(), UsageError> {
    let args = Args::parse(&strings(&["check", "--to", "x", "file"]), &["to"])?;
    assert_eq!(args.get("to"), Some("x"));
    assert_eq!(args.positional, ["check", "file"]);
    Ok(())
}

#[test]
fn bad_flags_are_usage_errors() {
    let known = &["to"];
    assert!(Args::parse(&strings(&["--from", "x"]), known).is_err());
    assert!(Args::parse(&strings(&["--to"]), known).is_err());
    assert!(Args::parse(&strings(&["--to", "a", "--to", "b"]), known).is_err());
}

#[test]
fn values_parse_or_fail() -> Result<(), UsageError> {
    let args = Args::parse(&strings(&["--port", "80"]), &["port"])?;
    assert_eq!(args.parsed::<u16>("port")?, Some(80));
    let bad = Args::parse(&strings(&["--port", "x"]), &["port"])?;
    assert!(bad.parsed::<u16>("port").is_err());
    Ok(())
}
