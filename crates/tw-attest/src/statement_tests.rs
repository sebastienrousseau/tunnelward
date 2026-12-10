// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

const FIXTURE: &str = include_str!("../tests/vectors/statement.json");

fn fixture() -> serde_json::Value {
    serde_json::from_str(FIXTURE).unwrap()
}

fn problems(value: &serde_json::Value) -> Vec<String> {
    serde_json::from_value::<Statement>(value.clone())
        .unwrap()
        .problems()
}

#[test]
fn passmcps_own_fixture_has_no_problems() {
    assert_eq!(problems(&fixture()), Vec::<String>::new());
}

#[test]
fn the_subject_digest_is_passmcps() {
    // passmcp-reporting's fixture names this digest for this target.
    assert_eq!(
        subject_digest("http", " https://mcp.example.com/mcp "),
        "a386a033799c95c21f3d01b2f0efcf71b95b1ef2a420908ce34e3c1eb41a2325"
    );
}

#[test]
fn each_edit_is_a_problem() {
    let edits: [(&str, serde_json::Value); 9] = [
        ("/_type", "x".into()),
        ("/predicateType", "x".into()),
        ("/subject/0/name", "https://other.example/mcp".into()),
        ("/subject/0/digest/sha256", "00".into()),
        ("/predicate/subjectKind", "artifact".into()),
        ("/predicate/target/transport", "ftp".into()),
        ("/predicate/instrument/name", "".into()),
        ("/predicate/counts/pass", 99.into()),
        ("/predicate/judgedAgainst/checkInventory", "".into()),
    ];
    for (path, value) in edits {
        let mut statement = fixture();
        *statement.pointer_mut(path).unwrap() = value;
        assert!(!problems(&statement).is_empty(), "{path} was not caught");
    }
}

#[test]
fn each_missing_part_names_itself() {
    let empty = serde_json::json!([]);
    let cases: [(&str, serde_json::Value, &str); 7] = [
        ("/subject", empty.clone(), "0 subjects, not one"),
        (
            "/subject/0/digest",
            serde_json::json!({}),
            "the subject has no sha256 or sha512 digest",
        ),
        (
            "/predicate/target/endpoint",
            " ".into(),
            "the target has no endpoint",
        ),
        ("/predicate/ranAt", "".into(), "no run time"),
        ("/predicate/verdicts", empty, "no verdicts"),
        (
            "/predicate/judgedAgainst/rubric",
            "".into(),
            "a score with no rubric version",
        ),
        ("/predicate/verdicts/0/id", "".into(), "a verdict has no id"),
    ];
    for (path, value, said) in cases {
        let mut statement = fixture();
        *statement.pointer_mut(path).unwrap() = value;
        let found = problems(&statement);
        assert!(found.iter().any(|p| p == said), "{path}: {found:?}");
    }
}

#[test]
fn every_status_is_counted_and_another_is_named() {
    let mut statement = fixture();
    let predicate = statement.pointer_mut("/predicate").unwrap();
    predicate["verdicts"] = serde_json::json!([
        { "id": "a", "status": "warn" },
        { "id": "b", "status": "skip" },
        { "id": "c", "status": "info" },
    ]);
    predicate["counts"] = serde_json::json!({ "warn": 1, "skip": 1, "info": 1 });
    assert_eq!(problems(&statement), Vec::<String>::new());
    *statement
        .pointer_mut("/predicate/verdicts/0/status")
        .unwrap() = "maybe".into();
    let found = problems(&statement);
    assert!(
        found.contains(&r#"verdict "a" has status "maybe""#.to_owned()),
        "{found:?}"
    );
}

#[test]
fn a_sha512_digest_counts_and_must_recompute() {
    let mut statement = fixture();
    let digests = statement.pointer_mut("/subject/0/digest").unwrap();
    *digests = serde_json::json!({ "sha512": "00" });
    assert_eq!(
        problems(&statement),
        ["the subject sha512 digest does not cover the target"]
    );
}
