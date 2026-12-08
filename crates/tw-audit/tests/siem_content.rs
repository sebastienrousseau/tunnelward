// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The Splunk and Sentinel content in `deploy/siem/` against the events
//! this crate exports: every field a search or rule names is in an OCSF
//! event built from audit lines with every field set, every `class_uid`
//! it filters on is one the export writes, and both SIEMs carry the same
//! rules. A renamed or dropped OCSF field fails here, not in a SOC.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tunnelward_audit::{GENESIS, ocsf};

type Res = Result<(), Box<dyn std::error::Error>>;

fn siem() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/siem")
}

/// Audit lines of each kind with every field the export reads set.
const ENTRIES: [&str; 4] = [
    r#""kind":"request","request_id":"R1","method":"POST","host":"api.example","path":"/mcp","client":"ab","client_cert":"cc","client_id":"agent-1","provider":"claude","evidence":"network","mismatches":["provider"],"user_agent":"ua","traceparent":"tp","mcp_session":"s1","calls":[{"method":"tools/call","tool":"read"}],"request_digest":"d1","decision":"forwarded","status":200,"bytes":10,"result_digest":"d2","elapsed_us":900,"receipt":"r","risk":82,"risk_signals":["burst"],"would_deny":"rule 2""#,
    r#""kind":"request","request_id":"R2","method":"GET","path":"/mcp","client":"ab","evidence":"declared","decision":"refused","error":"TW-I004","status":429,"bytes":0,"elapsed_us":10"#,
    r#""kind":"admin","action":"drain","target":"route=pay","changed":true,"peer":"cd","actor":"ops-7""#,
    r#""kind":"registration","decision":"refused","error":"TW-R003","reason":"wrong id","peer":"ef","certificate":"spiffe://a/x","spiffe_id":"spiffe://a/y","connector_id":"c1","routes":["pay"],"domains":["pay.example"],"attestation":"at","server":"srv","server_version":"1","tools_digest":"td""#,
];

fn events() -> Vec<Value> {
    ENTRIES
        .iter()
        .filter_map(|body| {
            ocsf::event(&format!(
                r#"{{"seq":1,"prev":"{GENESIS}","time":1700000000000,{body}}}"#
            ))
        })
        .collect()
}

/// Whether `path` (`a.b.c`) names a value in some event.
fn present(events: &[Value], path: &str) -> bool {
    events.iter().any(|event| {
        path.split('.')
            .try_fold(event, |value, key| value.get(key))
            .is_some_and(|value| !value.is_null())
    })
}

/// The queries in the content: Splunk's `search =` lines, and every
/// line of the KQL files outside `//` comments. Each with its file.
fn queries() -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let splunk = fs::read_to_string(siem().join("splunk/savedsearches.conf"))?;
    for line in splunk.lines() {
        if let Some(search) = line.strip_prefix("search = ") {
            out.push(("savedsearches.conf".to_owned(), search.to_owned()));
        }
    }
    for file in kql_files()? {
        let text = fs::read_to_string(&file)?;
        let code: Vec<&str> = text
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect();
        out.push((file.display().to_string(), code.join("\n")));
    }
    Ok(out)
}

fn kql_files() -> Result<Vec<PathBuf>, std::io::Error> {
    let mut files = vec![siem().join("sentinel/TunnelwardOCSF.kql")];
    let mut rules: Vec<PathBuf> = fs::read_dir(siem().join("sentinel/rules"))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    rules.sort();
    files.extend(rules);
    Ok(files)
}

/// The OCSF paths a query names: dotted words, `{}` (Splunk's array
/// suffix) and KQL's `e.` (the event column) taken off.
fn paths(query: &str) -> BTreeSet<String> {
    query
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '{' | '}')))
        .filter(|word| word.contains('.') && !word.starts_with(|c: char| c.is_ascii_digit()))
        .map(|word| word.replace("{}", ""))
        .map(|word| word.strip_prefix("e.").map_or(word.clone(), str::to_owned))
        .collect()
}

#[test]
fn every_field_the_content_names_is_exported() -> Res {
    let events = events();
    assert_eq!(events.len(), ENTRIES.len(), "a sample line is not an event");
    let mut missing = Vec::new();
    let mut checked = 0;
    for (file, query) in queries()? {
        for path in paths(&query) {
            checked += 1;
            if !present(&events, &path) {
                missing.push(format!("{file}: {path}"));
            }
        }
    }
    assert!(
        checked > 40,
        "only {checked} fields found: the parser lost them"
    );
    assert!(
        missing.is_empty(),
        "not in any exported event: {missing:#?}"
    );
    Ok(())
}

#[test]
fn every_class_the_content_filters_on_is_exported() -> Res {
    let exported: BTreeSet<u64> = events()
        .iter()
        .filter_map(|e| e["class_uid"].as_u64())
        .collect();
    for (file, query) in queries()? {
        for part in query.split("class_uid").skip(1) {
            let digits: String = part
                .trim_start_matches(|c: char| c == '=' || c.is_whitespace())
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(class) = digits.parse::<u64>() {
                assert!(
                    exported.contains(&class),
                    "{file}: class_uid {class} is not exported"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn splunk_and_sentinel_carry_the_same_rules() -> Res {
    let splunk = fs::read_to_string(siem().join("splunk/savedsearches.conf"))?;
    let stanzas: BTreeSet<String> = splunk
        .lines()
        .filter_map(|l| l.strip_prefix('[')?.strip_suffix(']').map(str::to_owned))
        .collect();
    let mut rules = BTreeSet::new();
    for file in kql_files()?.into_iter().skip(1) {
        let text = fs::read_to_string(&file)?;
        let name = text
            .lines()
            .find_map(|l| l.strip_prefix("// Name: "))
            .ok_or(format!("{}: no // Name: line", file.display()))?;
        rules.insert(name.to_owned());
    }
    assert_eq!(stanzas, rules);
    assert_eq!(stanzas.len(), 6);
    Ok(())
}

#[test]
fn the_parser_finds_paths_the_way_the_content_writes_them() {
    let found = paths("x=1 unmapped.mismatches{}=* | tostring(e.actor.user.uid) e.g 0.5");
    let want: BTreeSet<String> = ["unmapped.mismatches", "actor.user.uid", "g"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(found, want);
}
