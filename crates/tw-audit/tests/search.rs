// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Audit search and the dispute bundle, on logs a `Sink` wrote: search
//! answers only from a log that verifies, and a bundle proves one
//! request's entry offline, with its receipt, or fails.

use std::path::{Path, PathBuf};

use tunnelward_audit::dispute::{self, Bundle};
use tunnelward_audit::search::{self, Query};
use tunnelward_audit::{Call, Entry, RequestEntry, Settings, Sink, receipt};
use tunnelward_crypto::composite::SigningKey;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tw-search-{name}-{}-{}",
        std::process::id(),
        tunnelward_audit::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| unreachable!("{e:?}"));
    dir
}

fn keypair() -> (SigningKey, Vec<u8>) {
    let (key, _) = SigningKey::generate().unwrap_or_else(|e| unreachable!("{e:?}"));
    let public = key.public_key();
    (key, public)
}

/// Request `n`: every third refused with TW-P001 and risk 80, tools
/// alternate between `read` and `write`, client `agent-{n % 2}`.
fn request(n: u64) -> RequestEntry {
    let mut entry = RequestEntry::default();
    entry.request_id = format!("R{n}");
    entry.method = "POST".into();
    entry.path = if n.is_multiple_of(2) {
        "/mcp/files".into()
    } else {
        "/mcp/mail".into()
    };
    entry.client = "c1".into();
    entry.client_id = Some(format!("agent-{}", n % 2));
    entry.evidence = "declared".into();
    entry.calls = vec![Call {
        method: "tools/call".into(),
        tool: Some(if n.is_multiple_of(2) {
            "read".into()
        } else {
            "write".into()
        }),
        arguments: None,
    }];
    if n.is_multiple_of(3) {
        entry.decision = "refused".into();
        entry.error = Some("TW-P001".into());
        entry.status = 403;
        entry.risk = Some(80);
    } else {
        entry.decision = "forwarded".into();
        entry.status = 200;
        entry.risk = Some(10);
    }
    entry
}

/// Writes `entries` requests, a checkpoint every `every` lines; with
/// `close`, a last checkpoint signs the tail. Returns R0's receipt.
fn write(path: &Path, key: SigningKey, entries: u64, every: u64, close: bool) -> Option<String> {
    let mut settings = Settings::new(path.to_owned(), key, [7; 32]);
    settings.checkpoint_every = every;
    settings.receipts = true;
    let sink = Sink::open(settings).unwrap_or_else(|e| unreachable!("{e:?}"));
    let mut first = None;
    for n in 0..entries {
        let mut entry = request(n);
        let text = sink.receipt(&receipt::Receipt::from_entry(&entry));
        if let Some(text) = &text {
            entry.receipt = Some(tunnelward_audit::digest(text.as_bytes()));
        }
        if n == 0 {
            first = text;
        }
        sink.record(Entry::Request(Box::new(entry)), None);
    }
    if close {
        sink.close();
    } else {
        // Let the writer drain without the closing checkpoint.
        std::thread::sleep(std::time::Duration::from_millis(300));
        std::mem::forget(sink);
    }
    first
}

fn query(set: impl FnOnce(&mut Query)) -> Query {
    let mut query = Query::default();
    set(&mut query);
    query
}

fn ids(found: &search::Found) -> Vec<String> {
    found
        .hits
        .iter()
        .filter_map(|hit| match &hit.entry {
            Entry::Request(r) => Some(r.request_id.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn search_filters_newest_first_and_caps_the_results() {
    let dir = dir("filters");
    let path = dir.join("audit.jsonl");
    let (key, public) = keypair();
    let _ = write(&path, key, 12, 5, true);
    let keys = [public];
    let all =
        search::search(&path, &keys, &Query::default()).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(
        ids(&all),
        [
            "R11", "R10", "R9", "R8", "R7", "R6", "R5", "R4", "R3", "R2", "R1", "R0"
        ]
    );
    assert!(
        all.hits.iter().all(|h| h.signed),
        "the closing checkpoint signs every line"
    );

    let refused = query(|q| q.decision = Some("refused".into()));
    let found = search::search(&path, &keys, &refused).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(ids(&found), ["R9", "R6", "R3", "R0"]);

    let narrow = query(|q| {
        q.tool = Some("read".into());
        q.client_id = Some("agent-0".into());
        q.error = Some("TW-P001".into());
        q.min_risk = Some(50);
        q.path = Some("/mcp/files".into());
    });
    let found = search::search(&path, &keys, &narrow).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(ids(&found), ["R6", "R0"]);

    let one = query(|q| q.request_id = Some("R7".into()));
    let found = search::search(&path, &keys, &one).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(ids(&found), ["R7"]);

    let capped = query(|q| q.limit = 3);
    let found = search::search(&path, &keys, &capped).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(ids(&found), ["R11", "R10", "R9"], "the newest three");
    assert_eq!(found.matched, 12, "every match is counted");

    let huge = query(|q| q.limit = 1_000_000);
    assert_eq!(huge.bounded_limit(), search::MAX_LIMIT);
}

#[test]
fn search_marks_lines_no_checkpoint_signs_yet() {
    let dir = dir("unsigned");
    let path = dir.join("audit.jsonl");
    let (key, public) = keypair();
    let _ = write(&path, key, 7, 5, false);
    let found =
        search::search(&path, &[public], &Query::default()).unwrap_or_else(|e| unreachable!("{e}"));
    let signed: Vec<bool> = found.hits.iter().map(|h| h.signed).collect();
    assert_eq!(
        signed,
        [false, false, true, true, true, true, true],
        "R6 and R5 come after the checkpoint"
    );
}

#[test]
fn search_refuses_a_log_that_does_not_verify() {
    let dir = dir("tampered");
    let path = dir.join("audit.jsonl");
    let (key, public) = keypair();
    let _ = write(&path, key, 6, 5, true);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| unreachable!("{e:?}"));
    std::fs::write(&path, text.replacen("\"R2\"", "\"R9\"", 1))
        .unwrap_or_else(|e| unreachable!("{e:?}"));
    let error = search::search(&path, std::slice::from_ref(&public), &Query::default()).err();
    assert!(
        error.is_some_and(|e| e.contains("line 4")),
        "the edited line is named"
    );

    let (_, other) = keypair();
    let fresh = dir.join("fresh.jsonl");
    let (key, _) = keypair();
    let _ = write(&fresh, key, 3, 5, true);
    assert!(
        search::search(&fresh, &[other], &Query::default()).is_err(),
        "another key's log"
    );
}

#[test]
fn a_dispute_bundle_proves_one_request_offline() {
    let dir = dir("dispute");
    let path = dir.join("audit.jsonl");
    let (key, public) = keypair();
    let first = write(&path, key, 8, 5, true);
    let receipt = first.unwrap_or_else(|| unreachable!("receipts are on"));

    let bundle =
        dispute::bundle(&path, "R0", Some(receipt.clone())).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(bundle.format, dispute::FORMAT);
    assert_eq!(
        bundle.lines.len(),
        6,
        "R0 to R4, then the checkpoint after five lines"
    );
    let checked = dispute::check(&bundle, std::slice::from_ref(&public))
        .unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(checked.entry.request_id, "R0");
    assert_eq!(checked.entry.decision, "refused");
    assert_eq!(checked.checkpoint_seq, 5);
    assert!(checked.receipt.is_some_and(|r| r.request_id == "R0"));

    // Through JSON and back, as it is sent.
    let text = serde_json::to_string(&bundle).unwrap_or_else(|e| unreachable!("{e:?}"));
    let read: Bundle = serde_json::from_str(&text).unwrap_or_else(|e| unreachable!("{e:?}"));
    assert!(dispute::check(&read, std::slice::from_ref(&public)).is_ok());

    let later = dispute::bundle(&path, "R6", None).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(later.lines.len(), 3, "R6, R7, then the closing checkpoint");
    assert!(
        dispute::check(&later, std::slice::from_ref(&public)).is_ok_and(|c| c.receipt.is_none())
    );

    assert!(
        dispute::bundle(&path, "R99", None).is_err(),
        "no such request"
    );
}

#[test]
fn a_dispute_bundle_that_was_altered_fails() {
    let dir = dir("altered");
    let path = dir.join("audit.jsonl");
    let (key, public) = keypair();
    let first = write(&path, key, 6, 5, true);
    let receipt = first.unwrap_or_else(|| unreachable!("receipts are on"));
    let good = dispute::bundle(&path, "R0", Some(receipt)).unwrap_or_else(|e| unreachable!("{e}"));
    let keys = [public];

    let mut edited = good.clone();
    edited.lines[0] = edited.lines[0].replace("\"refused\"", "\"forwarded\"");
    assert!(
        dispute::check(&edited, &keys).is_err(),
        "an edited entry breaks the chain"
    );

    let mut dropped = good.clone();
    dropped.lines.remove(2);
    assert!(
        dispute::check(&dropped, &keys).is_err(),
        "a dropped line breaks the order"
    );

    let mut cut = good.clone();
    cut.lines.pop();
    assert!(
        dispute::check(&cut, &keys).is_err(),
        "no checkpoint signs it"
    );

    let mut other = good.clone();
    other.request_id = "R1".into();
    assert!(
        dispute::check(&other, &keys).is_err(),
        "the bundle names another request"
    );

    let (_, stranger) = keypair();
    assert!(
        dispute::check(&good, &[stranger]).is_err(),
        "another gateway's key"
    );

    let mut swapped = dispute::bundle(&path, "R1", None).unwrap_or_else(|e| unreachable!("{e}"));
    swapped.receipt = good.receipt.clone();
    assert!(
        dispute::check(&swapped, &keys).is_err(),
        "R0's receipt with R1's entry"
    );

    let mut format = good;
    format.format = "tunnelward-dispute/2".into();
    assert!(dispute::check(&format, &keys).is_err(), "an unknown format");
}

#[test]
fn a_request_no_checkpoint_signs_yet_has_no_bundle() {
    let dir = dir("pending");
    let path = dir.join("audit.jsonl");
    let (key, _) = keypair();
    let _ = write(&path, key, 7, 5, false);
    let error = dispute::bundle(&path, "R6", None).err();
    assert!(
        error.is_some_and(|e| e.contains("no checkpoint")),
        "R6 waits for the next checkpoint"
    );
}

#[test]
fn the_sink_names_every_key_its_log_needs() {
    let dir = dir("keys");
    let path = dir.join("audit.jsonl");
    let (old, old_public) = keypair();
    let _ = write(&path, old, 3, 100, true);

    // Restarted under a new key, naming the old one, then rotated again.
    let (now, now_public) = keypair();
    let mut settings = Settings::new(path.clone(), now, [7; 32]);
    settings.previous_keys = vec![old_public.clone()];
    let sink = Sink::open(settings).unwrap_or_else(|e| unreachable!("{e:?}"));
    assert_eq!(sink.path(), path.as_path());
    sink.record(Entry::Request(Box::new(request(3))), None);
    let (next, next_public) = keypair();
    let _ = sink.rotate(next).unwrap_or_else(|e| unreachable!("{e}"));
    sink.record(Entry::Request(Box::new(request(4))), None);
    let keys = sink.public_keys();
    sink.close();

    assert_eq!(keys, [old_public, now_public, next_public.clone()]);
    let found = search::search(&path, &keys, &Query::default()).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(ids(&found), ["R4", "R3", "R2", "R1", "R0"]);
    assert!(
        search::search(&path, &[next_public], &Query::default()).is_err(),
        "the newest key alone does not verify the older checkpoints"
    );
}
