// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Audit search, on logs a `Sink` wrote: it answers only from a log
//! that verifies.

mod common;

use std::path::Path;

use common::{dir, keypair, request, write};
use tunnelward_audit::search::{self, Query};
use tunnelward_audit::{AdminEntry, Entry, Settings, Sink};

fn query(set: impl FnOnce(&mut Query)) -> Query {
    let mut query = Query::default();
    set(&mut query);
    query
}

/// Searches, or fails the test with why not.
fn run(path: &Path, keys: &[Vec<u8>], query: &Query) -> search::Found {
    search::search(path, keys, query).unwrap_or_else(|e| unreachable!("{e}"))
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
    let all = run(&path, &keys, &Query::default());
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
    let found = run(&path, &keys, &refused);
    assert_eq!(ids(&found), ["R9", "R6", "R3", "R0"]);

    let narrow = query(|q| {
        q.tool = Some("read".into());
        q.client_id = Some("agent-0".into());
        q.error = Some("TW-P001".into());
        q.min_risk = Some(50);
        q.path = Some("/mcp/files".into());
    });
    let found = run(&path, &keys, &narrow);
    assert_eq!(ids(&found), ["R6", "R0"]);

    let one = query(|q| q.request_id = Some("R7".into()));
    let found = run(&path, &keys, &one);
    assert_eq!(ids(&found), ["R7"]);

    let capped = query(|q| q.limit = 3);
    let found = run(&path, &keys, &capped);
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
    let found =
        search::search(&path, &keys, &Query::default()).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(ids(&found), ["R4", "R3", "R2", "R1", "R0"]);
    assert!(
        search::search(&path, &[next_public], &Query::default()).is_err(),
        "the newest key alone does not verify the older checkpoints"
    );
}

/// A log of R0, an admin action, then R1, each a few milliseconds
/// apart; the times between them, and the public key.
fn mixed(path: &Path) -> ([u64; 2], Vec<u8>) {
    let (key, public) = keypair();
    let sink = Sink::open(Settings::new(path.to_owned(), key, [7; 32]))
        .unwrap_or_else(|e| unreachable!("{e:?}"));
    let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
    sink.record(Entry::Request(Box::new(request(0))), None);
    pause();
    let after_r0 = tunnelward_audit::now_ms();
    pause();
    let admin = AdminEntry::new("dark", "route=payments".into(), true, "p".into());
    sink.record(Entry::Admin(admin), None);
    pause();
    let after_admin = tunnelward_audit::now_ms();
    pause();
    sink.record(Entry::Request(Box::new(request(1))), None);
    sink.close();
    ([after_r0, after_admin], public)
}

/// What each hit is: a request id, or `admin`.
fn kinds(found: &search::Found) -> Vec<String> {
    let kind = |hit: &search::Hit| match &hit.entry {
        Entry::Request(r) => r.request_id.clone(),
        _ => "admin".to_owned(),
    };
    found.hits.iter().map(kind).collect()
}

/// A filter's name, and how it sets the query.
type Filter = (&'static str, fn(&mut Query));

#[test]
fn any_request_filter_leaves_admin_entries_out() {
    let dir = dir("mixed");
    let path = dir.join("audit.jsonl");
    let (_, public) = mixed(&path);
    let keys = [public];
    assert_eq!(
        kinds(&run(&path, &keys, &Query::default())),
        ["R1", "admin", "R0"]
    );
    let filters: [Filter; 8] = [
        ("request_id", |q| q.request_id = Some("R0".into())),
        ("decision", |q| q.decision = Some("refused".into())),
        ("tool", |q| q.tool = Some("read".into())),
        ("finding", |q| q.finding = Some("none".into())),
        ("client_id", |q| q.client_id = Some("agent-0".into())),
        ("path", |q| q.path = Some("/mcp".into())),
        ("error", |q| q.error = Some("TW-P001".into())),
        ("min_risk", |q| q.min_risk = Some(0)),
    ];
    for (name, set) in filters {
        let found = kinds(&run(&path, &keys, &query(set)));
        assert!(!found.contains(&"admin".to_owned()), "{name}: {found:?}");
    }
}

#[test]
fn since_and_until_bound_the_search_in_time() {
    let dir = dir("window");
    let path = dir.join("audit.jsonl");
    let ([after_r0, after_admin], public) = mixed(&path);
    let keys = [public];
    let since = query(|q| q.since = Some(after_r0));
    assert_eq!(kinds(&run(&path, &keys, &since)), ["R1", "admin"]);
    let until = query(|q| q.until = Some(after_admin));
    assert_eq!(kinds(&run(&path, &keys, &until)), ["admin", "R0"]);
    let between = query(|q| {
        q.since = Some(after_r0);
        q.until = Some(after_admin);
    });
    assert_eq!(kinds(&run(&path, &keys, &between)), ["admin"]);
}

#[test]
fn a_missing_log_is_named() {
    let path = dir("missing").join("audit.jsonl");
    let error = search::search(&path, &[], &Query::default())
        .err()
        .unwrap_or_default();
    assert!(
        error.starts_with(&format!("{}: ", path.display())),
        "{error}"
    );
}
