// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The dispute bundle, on logs a `Sink` wrote: it proves one request's
//! entry offline, with its receipt, or fails.

mod common;

use std::path::PathBuf;

use common::{dir, keypair, request, write};
use tunnelward_audit::dispute::{self, Bundle};
use tunnelward_audit::{Entry, RequestEntry, Settings, Sink, receipt};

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

/// Why `bundle` does not check under `keys`.
fn refused(bundle: &Bundle, keys: &[Vec<u8>]) -> String {
    dispute::check(bundle, keys)
        .err()
        .unwrap_or_else(|| unreachable!("it checked"))
}

/// A closed log of six requests with receipts, R0's bundle with its
/// receipt, and the log's key.
fn good_bundle(name: &str) -> (PathBuf, Bundle, [Vec<u8>; 1]) {
    let path = dir(name).join("audit.jsonl");
    let (key, public) = keypair();
    let receipt = write(&path, key, 6, 5, true).unwrap_or_else(|| unreachable!("receipts are on"));
    let good = dispute::bundle(&path, "R0", Some(receipt)).unwrap_or_else(|e| unreachable!("{e}"));
    (path, good, [public])
}

/// Why `good`, edited by `edit`, does not check under `keys`.
fn edited(good: &Bundle, keys: &[Vec<u8>], edit: impl Fn(&mut Bundle)) -> String {
    let mut bundle = good.clone();
    edit(&mut bundle);
    refused(&bundle, keys)
}

#[test]
fn a_dispute_bundle_with_a_line_changed_fails() {
    let (_, good, keys) = good_bundle("altered-lines");
    let changed = edited(&good, &keys, |b| {
        b.lines[0] = b.lines[0].replace("\"refused\"", "\"forwarded\"");
    });
    assert_eq!(
        changed, "line 2 does not follow the line before",
        "an edited entry"
    );
    let dropped = edited(&good, &keys, |b| drop(b.lines.remove(2)));
    assert_eq!(dropped, "line 3: seq is not 2", "a dropped line");
    let cut = edited(&good, &keys, |b| drop(b.lines.pop()));
    assert_eq!(
        cut, "no checkpoint ends the bundle",
        "no checkpoint signs it"
    );
    let alone = edited(&good, &keys, |b| b.lines.truncate(1));
    assert_eq!(alone, "no checkpoint ends the bundle", "the request alone");
}

#[test]
fn a_dispute_bundle_for_another_request_format_or_key_fails() {
    let (path, good, keys) = good_bundle("altered-claims");
    let other = edited(&good, &keys, |b| b.request_id = "R1".into());
    assert_eq!(other, "line 1 is request R0, not R1", "another request");
    let format = edited(&good, &keys, |b| b.format = "tunnelward-dispute/2".into());
    assert!(
        format.starts_with("format \"tunnelward-dispute/2\""),
        "{format}"
    );

    let (_, stranger) = keypair();
    let stranger = refused(&good, &[stranger]);
    assert!(
        stranger.starts_with("the checkpoint is signed by key "),
        "{stranger}"
    );

    let mut swapped = dispute::bundle(&path, "R1", None).unwrap_or_else(|e| unreachable!("{e}"));
    swapped.receipt = good.receipt.clone();
    let swapped = refused(&swapped, &keys);
    assert_eq!(
        swapped, "the receipt is for request R0, not R1",
        "R0's receipt with R1's entry"
    );
}

#[test]
fn a_bundle_must_start_with_its_request_and_end_at_one_checkpoint() {
    let dir = dir("shape");
    let path = dir.join("audit.jsonl");
    let (key, public) = keypair();
    let _ = write(&path, key, 6, 5, true);
    let good = dispute::bundle(&path, "R0", None).unwrap_or_else(|e| unreachable!("{e}"));
    let keys = [public];
    let with = |edit: &dyn Fn(&mut Bundle)| {
        let mut b = good.clone();
        edit(&mut b);
        refused(&b, &keys)
    };
    let unnumbered = with(&|b| {
        let mut v: serde_json::Value = serde_json::from_str(&b.lines[0]).unwrap_or_default();
        v.as_object_mut().map(|o| o.remove("seq"));
        b.lines[0] = v.to_string();
    });
    assert_eq!(unnumbered, "line 1 has no seq or time");
    let checkpoint = good.lines.last().cloned().unwrap_or_default();
    let not_a_request = with(&|b| b.lines[0].clone_from(&checkpoint));
    assert_eq!(not_a_request, "line 1 is not a request entry");
    let too_long = with(&|b| b.lines = vec![String::new(); dispute::MAX_LINES + 1]);
    assert_eq!(too_long, format!("more than {} lines", dispute::MAX_LINES));

    // The log runs on past the bundle's checkpoint to the closing one.
    let log = std::fs::read_to_string(&path).unwrap_or_default();
    let from = log.lines().skip_while(|l| *l != good.lines[0]);
    let past = with(&|b| b.lines = from.clone().map(str::to_owned).collect());
    assert_eq!(
        past,
        format!("line {} is a checkpoint before the end", good.lines.len())
    );

    // The closing checkpoint's signature on the bundle's checkpoint.
    let closing: serde_json::Value =
        serde_json::from_str(log.lines().last().unwrap_or("{}")).unwrap_or_default();
    let forged = with(&|b| {
        let last = b.lines.len() - 1;
        let mut v: serde_json::Value = serde_json::from_str(&b.lines[last]).unwrap_or_default();
        v["sig"] = closing["sig"].clone();
        b.lines[last] = v.to_string();
    });
    assert_eq!(forged, "the checkpoint's signature does not verify");
}

#[test]
fn a_receipt_the_entry_did_not_record_is_refused() {
    let dir = dir("recorded");
    let path = dir.join("audit.jsonl");
    let (key, public) = keypair();
    let mut settings = Settings::new(path.clone(), key, [7; 32]);
    settings.receipts = true;
    let sink = Sink::open(settings).unwrap_or_else(|e| unreachable!("{e:?}"));
    let mut entry = request(0);
    let issue = |e: &RequestEntry| {
        sink.receipt(&receipt::Receipt::from_entry(e))
            .unwrap_or_default()
    };
    entry.receipt = Some(tunnelward_audit::digest(issue(&entry).as_bytes()));
    let mut changed = request(0);
    changed.status = 599;
    let unrecorded = issue(&changed);
    sink.record(Entry::Request(Box::new(entry)), None);
    sink.close();
    let bundle =
        dispute::bundle(&path, "R0", Some(unrecorded)).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(
        refused(&bundle, &[public]),
        "the entry recorded a different receipt"
    );
}

#[test]
fn a_request_with_no_checkpoint_in_reach_has_no_bundle() {
    let dir = dir("far");
    let path = dir.join("audit.jsonl");
    let (key, _) = keypair();
    let entries = u64::try_from(dispute::MAX_LINES).unwrap_or(u64::MAX) + 1;
    let _ = write(&path, key, entries, entries * 2, true);
    let error = dispute::bundle(&path, "R0", None).err().unwrap_or_default();
    let want = format!(
        "no checkpoint within {} lines of request R0",
        dispute::MAX_LINES
    );
    assert!(error.ends_with(&want), "{error}");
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
