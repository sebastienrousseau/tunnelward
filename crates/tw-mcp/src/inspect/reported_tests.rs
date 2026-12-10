// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

fn reported(tool: &str, at: &str) -> Reported {
    Reported {
        tool: tool.into(),
        kind: Kind::HiddenUnicode,
        at: at.into(),
        withheld: false,
    }
}

#[test]
fn a_long_field_is_cut_at_a_character_boundary() {
    let tool = format!("a{}", "é".repeat(200));
    let read = Reported::decode(&reported(&tool, "").encode()).unwrap();
    assert_eq!(read.tool.len(), MAX_FIELD - 1);
    assert!(tool.starts_with(&read.tool));
}

#[test]
fn any_tool_name_and_pointer_round_trip_in_printable_ascii() {
    for tool in [
        "search",
        "météo",
        "天気",
        "e\u{200b}vil",
        "a\"b\\c",
        "tab\there",
        "🦀",
        "\u{7f}",
    ] {
        let one = reported(tool, "/content/0/text");
        let value = one.encode();
        assert!(value.bytes().all(|b| (b' '..=b'~').contains(&b)), "{value}");
        assert_eq!(Reported::decode(&value), Some(one), "{tool}");
    }
}

#[test]
fn long_names_and_pointers_are_cut_at_a_character_boundary() {
    let long = "é".repeat(MAX_FIELD);
    let value = reported(&long, &"/x".repeat(MAX_FIELD)).encode();
    let back = Reported::decode(&value).unwrap_or_else(|| reported("", ""));
    assert!(back.tool.len() <= MAX_FIELD && back.tool.chars().all(|c| c == 'é'));
    assert_eq!(back.at.len(), MAX_FIELD);
}

#[test]
fn values_that_are_not_findings_are_refused() {
    for text in [
        "",
        "{}",
        "not json",
        r#"{"tool":"t","kind":"poison","at":"","withheld":true}"#,
        r#"{"tool":"t","kind":"urls","at":"","withheld":"yes"}"#,
        r#"{"tool":1,"kind":"urls","at":"","withheld":true}"#,
    ] {
        assert_eq!(Reported::decode(text), None, "{text}");
    }
}
