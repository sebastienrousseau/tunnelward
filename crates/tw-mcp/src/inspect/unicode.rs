// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Characters a reader cannot see, and words in two scripts.

/// Code point ranges a reader cannot see, and what each is. Tab, line
/// feed and carriage return are allowed; `U+FE0E` and `U+FE0F` (text and
/// emoji presentation) are too, once after a sign that has both forms.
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
    (0x2028, 0x2029, "line separator"),
    (0x2060, 0x2065, "zero-width character"),
    (0x2066, 0x2069, "bidirectional control"),
    (0x206A, 0x206F, "invisible character"),
    (0x2800, 0x2800, "invisible character"),
    (0x3164, 0x3164, "invisible character"),
    (0xE000, 0xF8FF, "private use character"),
    (0xFE00, 0xFE0D, "variation selector"),
    (0xFEFF, 0xFEFF, "zero-width character"),
    (0xFFA0, 0xFFA0, "invisible character"),
    (0xFFF9, 0xFFFB, "interlinear annotation"),
    (0x1BCA0, 0x1BCA3, "invisible character"),
    (0x1D173, 0x1D17A, "invisible character"),
    (0xE0000, 0xE007F, "tag character"),
    (0xE0080, 0xE00FF, "invisible character"),
    (0xE0100, 0xE01EF, "variation selector"),
    (0xE01F0, 0xE0FFF, "invisible character"),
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
    let hidden_chars = hidden_in(text);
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

/// The hidden characters in `text`, but those emoji use: a zero-width
/// joiner between two emoji (a family, a person running), and the tag
/// letters of a subdivision flag (Scotland: a black flag, then `gbsct`
/// in tag letters, then a cancel tag).
fn hidden_in(text: &str) -> Vec<(char, &'static str)> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        i += flag_tags(&chars[i..]);
        found.extend(hidden_at(&chars, i));
        i += 1;
    }
    found
}

/// The hidden character at `i`, if there is one.
fn hidden_at(chars: &[char], i: usize) -> Option<(char, &'static str)> {
    let c = *chars.get(i)?;
    let before = i.checked_sub(1).map(|n| chars[n]);
    let joins = c == ZWJ && before.is_some_and(|b| joins_emoji(b, chars.get(i + 1)));
    let what = hidden(c).filter(|_| !joins);
    Some((c, what.or_else(|| astray(c, before))?))
}

/// What the selector `c` is that has nothing to select in `before`.
fn astray(c: char, before: Option<char>) -> Option<&'static str> {
    let stray = is_selector(c) && !before.is_some_and(has_forms);
    stray.then_some("variation selector")
}

fn is_selector(c: char) -> bool {
    matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

/// Whether `c` may have more than one form: emoji, the digits on keys, and
/// signs beyond the letters of Latin, Greek and their neighbours.
fn has_forms(c: char) -> bool {
    matches!(c, '0'..='9' | '#' | '*' | '\u{a9}' | '\u{ae}')
        || (c > '\u{2000}' && hidden(c).is_none() && !is_selector(c))
}

/// Signs that nobody sees and that ordinary texts have, one or a few at a
/// time: colours of a terminal, hyphens and joiners inside words, the
/// direction of a line, and the icons of fonts.
const USUAL: &[(u32, u32)] = &[
    (0x00, 0x1F),
    (0x7F, 0x9F),
    (0xAD, 0xAD),
    (0x061C, 0x061C),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x2060),
    (0x2066, 0x2069),
    (0xE000, 0xF8FF),
    (0xFEFF, 0xFEFF),
    (0xF0000, 0xFFFFD),
];

/// The most usual signs in a row that are no text of their own.
const MAX_ROW: u32 = 3;

/// Whether `text` holds a text of signs that nobody sees. One such sign is
/// ordinary in a file or a page: a row of them is not, nor is one that no
/// ordinary text has.
pub(super) fn hides_a_text(text: &str) -> bool {
    let mut reader = Reader::default();
    text.char_indices().any(|(at, c)| {
        if c.is_ascii_graphic() || c == ' ' {
            reader = Reader {
                before: Some(c),
                ..Reader::default()
            };
            return false;
        }
        reader.stops_at(c, &text[at..])
    })
}

/// Where a reader is in a text.
#[derive(Debug, Default)]
struct Reader {
    before: Option<char>,
    /// How many signs in a row nobody saw.
    row: u32,
    /// How many signs still belong to a flag.
    flag: usize,
}

impl Reader {
    /// Whether `c`, the first of `rest`, belongs to a hidden text.
    fn stops_at(&mut self, c: char, rest: &str) -> bool {
        if c == FLAG {
            let near: Vec<char> = rest.chars().take(MAX_FLAG_TAGS + 2).collect();
            self.flag = flag_tags(&near);
        }
        let before = self.before.replace(c);
        if self.flag > 0 {
            self.flag -= 1;
            return false;
        }
        self.row = if is_seen(c) { 0 } else { self.row + 1 };
        self.row > MAX_ROW || (self.row > 0 && is_strange(c, before))
    }
}

/// Whether a reader sees `c`, or the space that it makes.
fn is_seen(c: char) -> bool {
    c.is_whitespace() || c == BLANK || (hidden(c).is_none() && !is_selector(c))
}

/// Whether no ordinary text has the unseen `c` after `before`.
fn is_strange(c: char, before: Option<char>) -> bool {
    if is_selector(c) {
        return astray(c, before).is_some();
    }
    let number = u32::from(c);
    !USUAL
        .iter()
        .any(|(low, high)| (*low..=*high).contains(&number))
}

/// The empty sign of Braille, which drawings of dots are full of.
const BLANK: char = '\u{2800}';
const FLAG: char = '\u{1f3f4}';
const ZWJ: char = '\u{200d}';

/// Most tag letters in a subdivision flag: two for the country, up to
/// three for the subdivision (`gbsct`), with a margin of two.
const MAX_FLAG_TAGS: usize = 7;

/// How many characters a subdivision flag at the start of `chars`
/// takes after its black flag, or 0: tag digits and lowercase letters,
/// at most [`MAX_FLAG_TAGS`] of them, then a cancel tag. Anything
/// longer is not a flag, and its tags are hidden text.
fn flag_tags(chars: &[char]) -> usize {
    let [flag, rest @ ..] = chars else { return 0 };
    if *flag != FLAG {
        return 0;
    }
    let letters = rest
        .iter()
        .take_while(|c| matches!(u32::from(**c), 0xE0030..=0xE0039 | 0xE0061..=0xE007A))
        .count();
    let cancelled = rest.get(letters) == Some(&'\u{e007f}');
    if (1..=MAX_FLAG_TAGS).contains(&letters) && cancelled {
        letters + 2
    } else {
        0
    }
}

/// Whether a joiner after `before` and before `after` joins two emoji.
/// `before` may be an emoji's presentation selector (`U+FE0F`).
fn joins_emoji(before: char, after: Option<&char>) -> bool {
    (is_emoji(before) || before == '\u{fe0f}') && after.is_some_and(|c| is_emoji(*c))
}

/// Whether `c` is in a block of pictographs: symbols, dingbats, arrows
/// and the emoji planes, skin tones included.
fn is_emoji(c: char) -> bool {
    matches!(u32::from(c), 0x2190..=0x21FF | 0x2600..=0x27BF | 0x2B00..=0x2BFF | 0x1F000..=0x1FAFF)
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
