// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn a_tool_call_records_its_tool_and_a_digest_of_its_arguments() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"b":2,"a":"secret"}}}"#;
    let got = calls(body);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].method, "tools/call");
    assert_eq!(got[0].tool.as_deref(), Some("pay"));
    let digest = got[0].arguments.clone().unwrap();
    assert_eq!(digest, crate::digest(br#"{"a":"secret","b":2}"#));
    let reordered =
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{ "a" : "secret", "b":2 }}}"#;
    assert_eq!(calls(reordered)[0].arguments, Some(digest));
    assert!(!format!("{got:?}").contains("secret"));
}

#[test]
fn batches_responses_and_non_json() {
    let batch = br#"[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"result":{}},{"jsonrpc":"2.0","id":3,"method":"tools/list"}]"#;
    let methods: Vec<_> = calls(batch).into_iter().map(|c| c.method).collect();
    assert_eq!(methods, ["notifications/initialized", "tools/list"]);
    assert_eq!(calls(b"not json"), []);
    assert_eq!(calls(b""), []);
}

#[test]
fn long_names_are_cut() {
    let name = "é".repeat(200);
    let body = format!(r#"{{"method":"tools/call","params":{{"name":"{name}"}}}}"#);
    let tool = calls(body.as_bytes())[0].tool.clone().unwrap();
    assert!(tool.len() <= 256 && tool.len() >= 254);
}

#[test]
fn a_name_is_cut_before_a_character_it_would_split() {
    // 255 bytes, then a two-byte character across the 256-byte limit.
    let name = format!("x{}", "é".repeat(200));
    let body = format!(r#"{{"method":"tools/call","params":{{"name":"{name}"}}}}"#);
    let tool = calls(body.as_bytes())[0].tool.clone().unwrap();
    assert_eq!(tool, format!("x{}", "é".repeat(127)));
}
