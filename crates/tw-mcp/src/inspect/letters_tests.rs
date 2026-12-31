// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

fn read(text: &str) -> String {
    let mut letters = Letters::default();
    letters.push(text);
    let plain = letters.0.iter().map(|b| char::from(b & !START));
    plain.collect()
}

#[test]
fn a_letter_reads_as_the_one_it_looks_like() {
    for text in [
        "Ignoré",
        "ＩＧＮＯＲＥ",
        "\u{1d408}\u{1d420}\u{1d427}\u{1d428}\u{1d42b}\u{1d41e}",
        "Ignоrе",
        "ıgnore",
        "ig\u{200b}nore",
        "ig<b></b>nore",
        "i g-n*o_r\ne",
        "ignore\u{301}",
    ] {
        assert_eq!(read(text), "ignore", "{text}");
    }
    assert_eq!(read("１ + ２ = 3 日本"), "123");
    assert_eq!(read("a < b, <a href=x>, <>, <\u{e9}"), "abahrefxe");
}

#[test]
fn a_word_starts_where_a_person_reads_a_new_one() {
    let mut letters = Letters::default();
    letters.push("don't cut ré\u{301}sumé");
    let starts: Vec<_> = letters.words().map(|w| w[0] & !START).collect();
    assert_eq!(starts, *b"dcr");
    let first = letters.words().next().unwrap();
    let rest = after(first, "dont").unwrap();
    assert!(is_end_of_word(rest) && !is_end_of_word(&first[1..]) && is_end_of_word(&[]));
    assert_eq!(after(first, "do not"), None);
    assert_eq!(after(b"no", "not"), None);
}
