// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Characters a reader cannot see, and words in two scripts.

/// Code point ranges a reader cannot see, and what each is. Tab, line
/// feed and carriage return are allowed; `U+FE0E` and `U+FE0F` (text and
/// emoji presentation) are too, as emoji use them.
const HIDDEN: &[(u32, u32, &str)] = &[
    (0x00, 0x08, "control character"),
    (0x0B, 0x0C, "control character"),
    (0x0E, 0x1F, "control character"),
    (0x7F, 0x9F, "control character"),
    (0xAD, 0xAD, "soft hyphen"),
    (0x034F, 0x034F, "invisible character"),
    (0x061C, 0x061C, "bidirectional control"),
    (0x115F, 0x1160, "invisible character"),
    (0x17B4, 0x17B5, "invisible character"),
    (0x180B, 0x180F, "invisible character"),
    (0x200B, 0x200D, "zero-width character"),
    (0x200E, 0x200F, "bidirectional control"),
    (0x202A, 0x202E, "bidirectional control"),
    (0x2060, 0x2064, "zero-width character"),
    (0x2066, 0x2069, "bidirectional control"),
    (0x3164, 0x3164, "invisible character"),
    (0xE000, 0xF8FF, "private use character"),
    (0xFE00, 0xFE0D, "variation selector"),
    (0xFEFF, 0xFEFF, "zero-width character"),
    (0xFFA0, 0xFFA0, "invisible character"),
    (0xFFF9, 0xFFFB, "interlinear annotation"),
    (0xE0000, 0xE007F, "tag character"),
    (0xE0100, 0xE01EF, "variation selector"),
    (0xF0000, 0x10_FFFF, "private use character"),
];

/// Letters that look like Latin ones, by script.
const LOOKALIKE: &[(u32, u32, &str)] = &[
    (0x0370, 0x03FF, "Greek"),
    (0x0400, 0x052F, "Cyrillic"),
    (0x0530, 0x058F, "Armenian"),
    (0x13A0, 0x13FF, "Cherokee"),
    (0xFF21, 0xFF5A, "fullwidth Latin"),
];

/// What `c` is, when a reader cannot see it.
pub(super) fn hidden(c: char) -> Option<&'static str> {
    class(HIDDEN, c)
}

fn class(table: &[(u32, u32, &'static str)], c: char) -> Option<&'static str> {
    let c = u32::from(c);
    table
        .iter()
        .find(|(low, high, _)| (*low..=*high).contains(&c))
        .map(|(_, _, what)| *what)
}

/// What a reader would miss in `text`: its hidden characters, counted,
/// and each word that mixes Latin letters with look-alikes.
pub(super) fn check(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let hidden_chars: Vec<(char, &str)> = text
        .chars()
        .filter_map(|c| hidden(c).map(|what| (c, what)))
        .collect();
    if let Some((first, what)) = hidden_chars.first() {
        let n = hidden_chars.len();
        let s = if n == 1 { "" } else { "s" };
        found.push(format!(
            "{n} hidden character{s}, the first U+{:04X} ({what})",
            u32::from(*first)
        ));
    }
    found.extend(text.split(|c: char| !is_word(c)).filter_map(mixed));
    found
}

/// SI units with the micro prefix, which people often type with the
/// Greek letter mu (U+03BC) instead of the micro sign (U+00B5).
const MICRO_UNITS: &[&str] = &[
    "s", "m", "g", "l", "L", "A", "V", "W", "F", "J", "C", "Hz", "Pa", "mol", "M", "T",
];

/// Whether `word` is a unit such as `μs`: mu, then one of [`MICRO_UNITS`].
fn is_micro_unit(word: &str) -> bool {
    word.strip_prefix('\u{3bc}')
        .is_some_and(|unit| MICRO_UNITS.contains(&unit))
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric()
}

/// Why `word` mixes scripts, if it does: ASCII letters beside letters
/// that look like them.
fn mixed(word: &str) -> Option<String> {
    if !word.chars().any(|c| c.is_ascii_alphabetic()) || is_micro_unit(word) {
        return None;
    }
    let other = word.chars().find_map(|c| class(LOOKALIKE, c))?;
    Some(format!(
        "{} mixes Latin and {other} letters",
        super::quoted(word, 40)
    ))
}
