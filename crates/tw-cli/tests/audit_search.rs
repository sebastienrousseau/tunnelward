// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `tunnelward audit search` and `audit dispute` on a log signed with a
//! key `audit keygen` made: search prints only from a log that verifies,
//! and a dispute bundle checks offline until anything in it changes.

mod common;

use std::path::Path;

use common::{Res, pki_dir, text, tunnelward};
use tunnelward_audit::{Call, Entry, RequestEntry, Settings, Sink, receipt};
use tunnelward_crypto::composite::SigningKey;

/// Writes requests R0 to R4 (R1 and R3 refused, calling `delete`) signed
/// with the key at `key`; the receipt of R1.
fn write_log(key: &Path, log: &Path) -> Res<String> {
    let signing = SigningKey::from_bytes(&std::fs::read(key)?)?;
    let mut settings = Settings::new(log.to_owned(), signing, [3; 32]);
    settings.checkpoint_every = 3;
    settings.receipts = true;
    let sink = Sink::open(settings)?;
    let mut kept = String::new();
    for n in 0..5 {
        let mut entry = RequestEntry::default();
        entry.request_id = format!("R{n}");
        entry.method = "POST".into();
        entry.path = "/mcp".into();
        entry.evidence = "declared".into();
        let refused = n % 2 == 1;
        entry.decision = if refused { "refused" } else { "forwarded" }.into();
        entry.status = if refused { 403 } else { 200 };
        entry.calls = vec![Call {
            method: "tools/call".into(),
            tool: Some(if refused { "delete" } else { "read" }.into()),
            arguments: None,
        }];
        let text = sink
            .receipt(&receipt::Receipt::from_entry(&entry))
            .unwrap_or_default();
        entry.receipt = Some(tunnelward_audit::digest(text.as_bytes()));
        if n == 1 {
            kept = text;
        }
        sink.record(Entry::Request(Box::new(entry)), None);
    }
    sink.close();
    Ok(kept)
}

fn run(args: &[&str]) -> Res<(bool, String, String)> {
    let out = tunnelward(args)?;
    Ok((out.status.success(), text(&out.stdout), text(&out.stderr)))
}

fn s(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Newest first, with times and `signed`; a bad time is a usage error.
fn searches(public: &str, log: &Path) -> Res<()> {
    let (ok, out, err) = run(&[
        "audit",
        "search",
        "--key",
        public,
        "--decision",
        "refused",
        &s(log),
    ])?;
    assert!(ok, "{err}");
    let lines: Vec<serde_json::Value> = out
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let ids: Vec<&str> = lines
        .iter()
        .filter_map(|l| l["request_id"].as_str())
        .collect();
    assert_eq!(ids, ["R3", "R1"], "newest first");
    assert!(
        lines[0]["time"].as_str().is_some_and(|t| t.ends_with('Z')),
        "{out}"
    );
    assert_eq!(lines[0]["signed"], true);
    assert!(err.contains("2 matched"), "{err}");
    let (ok, _, err) = run(&[
        "audit",
        "search",
        "--key",
        public,
        "--since",
        "yesterday",
        &s(log),
    ])?;
    assert!(!ok && err.contains("RFC 3339"), "{err}");
    Ok(())
}

/// `audit export` prints one OCSF event per request, five here, and
/// names a log it cannot open.
fn exports(log: &Path) -> Res<()> {
    let (ok, out, err) = run(&["audit", "export", &s(log)])?;
    assert!(ok, "{err}");
    let events: Vec<serde_json::Value> = out
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let requests = events.iter().filter(|e| e["class_uid"] == 4002).count();
    assert_eq!(requests, 5, "{out}");
    let (ok, _, err) = run(&["audit", "export", "/nonexistent/audit.jsonl"])?;
    assert!(!ok && err.contains("/nonexistent/audit.jsonl: "), "{err}");
    Ok(())
}

/// `receipt verify` prints what the receipt signs, given as text, and
/// refuses it under another key.
fn receipts(dir: &Path, public: &str, kept: &str) -> Res<()> {
    let (ok, out, err) = run(&["receipt", "verify", "--key", public, kept])?;
    assert!(ok, "{err}");
    let signed: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(signed["request_id"], "R1", "{out}");
    let other = dir.join("other.key");
    let (ok, _, err) = run(&["audit", "keygen", "--out", &s(&other)])?;
    assert!(ok, "{err}");
    let other_public = s(&dir.join("other.key.pub"));
    let (ok, out, _) = run(&["receipt", "verify", "--key", &other_public, kept])?;
    assert!(!ok, "a receipt under another key: {out}");
    Ok(())
}

/// A bundle for R1 with its receipt, written once, checking offline.
fn disputes(dir: &Path, public: &str, log: &Path, kept: &str) -> Res<std::path::PathBuf> {
    let receipt = dir.join("r1.receipt");
    std::fs::write(&receipt, kept)?;
    let bundle = dir.join("r1.dispute.json");
    let make = |receipt: &[&str]| {
        let mut args = vec!["audit", "dispute", "--key", public, "--request", "R1"];
        args.extend_from_slice(receipt);
        let (b, l) = (s(&bundle), s(log));
        run(&[args, vec!["--out", &b, &l]].concat())
    };
    let (ok, out, err) = make(&["--receipt", &s(&receipt)])?;
    assert!(ok && out.contains("with its receipt"), "{out}{err}");
    let (ok, _, err) = make(&[])?;
    assert!(!ok && err.contains("exists"), "never over a file: {err}");

    let (ok, out, err) = run(&["audit", "dispute", "verify", "--key", public, &s(&bundle)])?;
    assert!(ok, "{err}");
    let proof: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(proof["request_id"], "R1");
    assert_eq!(proof["entry"]["decision"], "refused");
    assert_eq!(proof["receipt"], true);
    Ok(bundle)
}

/// Any edit fails: to the bundle, and to the log before a search.
fn refuses_edits(dir: &Path, public: &str, log: &Path, bundle: &Path) -> Res<()> {
    let edited = std::fs::read_to_string(bundle)?.replacen("refused", "forwarded", 1);
    let tampered = dir.join("tampered.json");
    std::fs::write(&tampered, edited)?;
    let (ok, _, err) = run(&["audit", "dispute", "verify", "--key", public, &s(&tampered)])?;
    assert!(!ok, "an edited bundle must fail: {err}");
    std::fs::write(
        log,
        std::fs::read_to_string(log)?.replacen("\"R0\"", "\"R9\"", 1),
    )?;
    let (ok, out, err) = run(&["audit", "search", "--key", public, &s(log)])?;
    assert!(!ok && out.is_empty(), "a broken log prints nothing: {out}");
    assert!(err.contains("does not verify"), "{err}");
    Ok(())
}

#[test]
fn search_then_a_dispute_bundle_that_checks_offline() -> Res<()> {
    let dir = pki_dir("audit-search")?;
    let key = dir.join("audit.key");
    let (ok, _, err) = run(&["audit", "keygen", "--out", &s(&key)])?;
    assert!(ok, "{err}");
    let public = s(&dir.join("audit.key.pub"));
    let log = dir.join("audit.jsonl");
    let kept = write_log(&key, &log)?;
    searches(&public, &log)?;
    receipts(&dir, &public, &kept)?;
    exports(&log)?;
    let bundle = disputes(&dir, &public, &log, &kept)?;
    refuses_edits(&dir, &public, &log, &bundle)?;
    Ok(std::fs::remove_dir_all(dir)?)
}
