// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The tool policy's file: `tunnelward policy test` and the gateway
//! file's `[policy]`.

mod common;

use common::{Res, pki_dir, text, tunnelward, write_config};

const POLICY: &str = r#"
default = "deny"
high_impact = ["transfer"]

[[rules]]
effect = "permit"
agents = ["claude"]
tools = ["read_*", "transfer"]

[[rules]]
effect = "forbid"
tools = ["read_secrets"]

[[rules]]
effect = "forbid"
mismatch = true
"#;

const CASES: &str = r#"
[[case]]
name = "claude reads"
agent = "claude"
path = "/mcp"
method = "tools/call"
tool = "read_balance"
evidence = "declared"
expect = "allow"

[[case]]
name = "a forbid wins"
agent = "claude"
path = "/mcp"
method = "tools/call"
tool = "read_secrets"
evidence = "cryptographic"
expect = "deny"

[[case]]
name = "a claim the evidence does not back is refused"
agent = "claude"
path = "/mcp"
method = "tools/call"
tool = "read_balance"
evidence = "declared"
mismatch = true
expect = "deny"

[[case]]
name = "transfer needs cryptographic evidence"
agent = "claude"
path = "/mcp"
method = "tools/call"
tool = "transfer"
evidence = "network"
expect = "deny"
"#;

fn write(dir: &std::path::Path, name: &str, text: &str) -> Res<String> {
    let path = dir.join(name);
    std::fs::write(&path, text)?;
    Ok(path.to_string_lossy().into_owned())
}

#[test]
fn cases_that_match_the_policy_pass() -> Res<()> {
    let dir = pki_dir("policy-pass")?;
    let (policy, cases) = (
        write(&dir, "policy.toml", POLICY)?,
        write(&dir, "cases.toml", CASES)?,
    );
    let out = tunnelward(&["policy", "test", "--policy", &policy, &cases])?;
    assert!(
        out.status.success(),
        "{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    assert!(text(&out.stdout).contains("4 cases, 0 failed"));
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn a_case_the_policy_decides_otherwise_fails() -> Res<()> {
    let dir = pki_dir("policy-fail")?;
    let policy = write(&dir, "policy.toml", POLICY)?;
    let wrong = CASES.replacen("expect = \"deny\"", "expect = \"allow\"", 1);
    let cases = write(&dir, "cases.toml", &wrong)?;
    let out = tunnelward(&["policy", "test", "--policy", &policy, &cases])?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("FAIL a forbid wins: expected allow, got deny"),
        "{stdout}"
    );
    assert!(stdout.contains("4 cases, 1 failed"), "{stdout}");
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn the_gateway_file_names_a_policy_that_must_check() -> Res<()> {
    let dir = pki_dir("policy-section")?;
    write(
        &dir,
        "policy.toml",
        &format!("filter_lists = [\"/mcp\"]\n{POLICY}"),
    )?;
    let config = write_config(&dir, "[policy]\nfile = \"policy.toml\"\n")?;
    let out = tunnelward(&["config", "check", &config.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let bad = "filter_lists = [\"mcp\"]\n\
               [[rules]]\neffect = \"maybe\"\npaths = [\"mcp\"]\nevidence = \"strong\"\n";
    write(&dir, "policy.toml", bad)?;
    let out = tunnelward(&["config", "check", &config.to_string_lossy()])?;
    let errors = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    for expected in [
        "rule 1: \"maybe\": give permit or forbid",
        "rule 1 paths: \"mcp\": start it with /",
        "rule 1 evidence \"strong\": give declared, network or cryptographic",
        "filter_lists: \"mcp\": start it with /",
    ] {
        assert!(
            errors.contains(expected),
            "{expected} missing from: {errors}"
        );
    }
    Ok(std::fs::remove_dir_all(dir)?)
}

const DELEGATED: &str = r#"
default = "allow"
user_tools = ["send_email"]

[[rules]]
effect = "forbid"
actors = ["intern-*"]
"#;

const DELEGATED_CASES: &str = r#"
[[case]]
name = "alice's agent sends her email"
agent = "mail"
actor = "mail-agent"
subject_kind = "user"
path = "/mcp"
method = "tools/call"
tool = "send_email"
evidence = "declared"
expect = "allow"

[[case]]
name = "a client acting for itself sends no email"
agent = "mail"
subject_kind = "client"
path = "/mcp"
method = "tools/call"
tool = "send_email"
evidence = "declared"
expect = "deny"

[[case]]
name = "nor does a call with no token"
path = "/mcp"
method = "tools/call"
tool = "send_email"
evidence = "network"
expect = "deny"

[[case]]
name = "an intern acting for alice is forbidden"
agent = "mail"
actor = "intern-7"
subject_kind = "user"
path = "/mcp"
method = "tools/call"
tool = "read_inbox"
evidence = "declared"
expect = "deny"

[[case]]
name = "a kind that is not one"
subject_kind = "robot"
path = "/mcp"
method = "tools/call"
evidence = "declared"
expect = "allow"
"#;

#[test]
fn delegated_calls_are_tested_by_actor_and_subject_kind() -> Res<()> {
    let dir = pki_dir("policy-delegated")?;
    let (policy, cases) = (
        write(&dir, "policy.toml", DELEGATED)?,
        write(&dir, "cases.toml", DELEGATED_CASES)?,
    );
    let out = tunnelward(&["policy", "test", "--policy", &policy, &cases])?;
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("FAIL a kind that is not one: subject_kind: give user or client"),
        "{stdout}"
    );
    assert!(stdout.contains("5 cases, 1 failed"), "{stdout}");
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn a_risk_over_100_and_evidence_that_is_no_level_are_named() -> Res<()> {
    let dir = pki_dir("policy-levels")?;
    let risky = format!("{POLICY}\n[[rules]]\neffect = \"forbid\"\nrisk = 101\n");
    let (policy, cases) = (
        write(&dir, "risky.toml", &risky)?,
        write(&dir, "cases.toml", CASES)?,
    );
    let out = tunnelward(&["policy", "test", "--policy", &policy, &cases])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("risk 101: give 0 to 100"),
        "{}",
        text(&out.stderr)
    );
    let policy = write(&dir, "policy.toml", POLICY)?;
    let psychic = CASES.replacen("evidence = \"network\"", "evidence = \"psychic\"", 1);
    let cases = write(&dir, "psychic.toml", &psychic)?;
    let out = tunnelward(&["policy", "test", "--policy", &policy, &cases])?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("evidence \"psychic\" is not a level"),
        "{stdout}"
    );
    assert!(stdout.contains("4 cases, 1 failed"), "{stdout}");
    Ok(std::fs::remove_dir_all(dir)?)
}
