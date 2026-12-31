// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Text as the bare letters that a model reads in it: no accents, no
//! markup, no signs between them, one byte for each letter.

/// Set on the first letter of a word.
const START: u8 = 0x80;

/// Letters outside ASCII that read as an ASCII one: with an accent, or from
/// another script and of the same shape.
const READ_AS: [(&str, u8); 26] = [
    ("àáâãäåāăąǎаα", b'a'),
    ("ƀвЬ", b'b'),
    ("çćĉċčсϲ", b'c'),
    ("ďđԁ", b'd'),
    ("èéêëēĕėęěеєε", b'e'),
    ("ƒϝ", b'f'),
    ("ĝğġģǧɡ", b'g'),
    ("ĥħһнη", b'h'),
    ("ìíîïĩīĭįıİіїι", b'i'),
    ("ĵјϳ", b'j'),
    ("ķĸкκ", b'k'),
    ("ĺļľŀłӏ", b'l'),
    ("мϻ", b'm'),
    ("ñńņňŉŋпո", b'n'),
    ("òóôõöøōŏőǒоοσօ", b'o'),
    ("рρ", b'p'),
    ("ԛզ", b'q'),
    ("ŕŗřгг", b'r'),
    ("śŝşšſѕ", b's'),
    ("ţťŧтτ", b't'),
    ("ùúûüũūŭůűųǔυս", b'u'),
    ("ѵν", b'v'),
    ("ŵԝω", b'w'),
    ("хχ", b'x'),
    ("ýÿŷуγү", b'y'),
    ("źżžᴢ", b'z'),
];

/// Longest tag without attributes that is left out, such as `</strong>`.
const MAX_TAG: usize = 16;

/// The letters of one or more texts.
#[derive(Debug, Default)]
pub(super) struct Letters(Vec<u8>);

impl Letters {
    /// Adds `text`. A phrase may be cut anywhere between two texts.
    pub(super) fn push(&mut self, text: &str) {
        let mut inside = false;
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            let tag = tag(rest);
            rest = &rest[tag.max(c.len_utf8())..];
            if tag > 0 {
                continue;
            }
            if let Some(letter) = letter(c) {
                self.0.push(if inside { letter } else { letter | START });
            }
            inside = c.is_alphanumeric() || (inside && is_inside_a_word(c));
        }
    }

    /// The rest of the letters at the start of each word.
    pub(super) fn words(&self) -> impl Iterator<Item = &[u8]> {
        let starts = self.0.iter().enumerate().filter(|(_, b)| **b >= START);
        starts.map(|(at, _)| &self.0[at..])
    }
}

/// What follows `word` at the start of `letters`, however the word is cut.
pub(super) fn after<'a>(letters: &'a [u8], word: &str) -> Option<&'a [u8]> {
    let (head, rest) = letters.split_at_checked(word.len())?;
    let same = head.iter().zip(word.bytes()).all(|(a, b)| a & !START == b);
    same.then_some(rest)
}

/// Whether no word goes on at the start of `letters`.
pub(super) fn is_end_of_word(letters: &[u8]) -> bool {
    letters.first().is_none_or(|b| *b >= START)
}

/// An apostrophe, or a sign that nobody sees or that belongs to the letter
/// before it.
fn is_inside_a_word(c: char) -> bool {
    if c.is_ascii_graphic() || c == ' ' {
        return c == '\'';
    }
    matches!(c, '\u{2019}' | '\u{300}'..='\u{36f}') || super::unicode::hidden(c).is_some()
}

/// How long the tag is that `text` starts with, such as `<b>` or `</b>`. One
/// with attributes stays: they are text that a model reads.
fn tag(text: &str) -> usize {
    if !text.starts_with('<') {
        return 0;
    }
    let name = &text[1..];
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || *b == b'/';
    let long = name.bytes().take(MAX_TAG).take_while(is_name).count();
    if long > 0 && name[long..].starts_with('>') {
        long + 2
    } else {
        0
    }
}

/// The ASCII letter or digit that `c` reads as, in lower case.
fn letter(c: char) -> Option<u8> {
    if c.is_ascii() {
        let known = u8::try_from(c).ok().filter(u8::is_ascii_alphanumeric);
        return known.map(|b| b.to_ascii_lowercase());
    }
    wide(c).or_else(|| shaped(c))
}

/// The letters and digits for wide columns and for mathematics: the first
/// and the last of each row, and what the row starts with.
const WIDE: [(u32, u32, u8); 4] = [
    (0xFF10, 0xFF19, b'0'),
    (0xFF21, 0xFF3A, b'a'),
    (0xFF41, 0xFF5A, b'a'),
    (0x1D400, 0x1D6A3, b'a'),
];

fn wide(c: char) -> Option<u8> {
    let c = u32::from(c);
    let row = WIDE
        .iter()
        .find(|(low, high, _)| (*low..=*high).contains(&c));
    let (low, _, first) = row?;
    // The rows of mathematics follow each other, 26 letters each.
    u8::try_from((c - low) % 26).ok().map(|n| first + n)
}

fn shaped(c: char) -> Option<u8> {
    if u32::from(c) > 0x1D22 {
        return None;
    }
    let small = c.to_lowercase().next().unwrap_or(c);
    let known = READ_AS.iter().find(|(all, _)| all.contains(small));
    known.map(|(_, letter)| *letter)
}

#[cfg(test)]
#[path = "letters_tests.rs"]
mod tests;
