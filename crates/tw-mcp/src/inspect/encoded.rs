// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encoded runs (base64, hex, percent-encoding, escapes) and links.

/// Shortest base64 run reported: 24 characters carry 18 bytes, enough
/// for a short instruction.
pub(super) const MIN_BASE64: usize = 24;

/// Longest hex run that is not reported unless it decodes to text: 128
/// characters, a SHA-512 digest. Digests, commit hashes and UUIDs are
/// common in examples and say nothing to a model.
pub(super) const MAX_HEX_DIGEST: usize = 128;

/// Fewest `%XX` or `\uXXXX`-style escapes in a row reported.
pub(super) const MIN_ESCAPES: usize = 6;

/// Shortest base64 run reported when it does not decode to text: an
/// opaque blob (a key, ciphertext, a compressed payload).
pub(super) const MIN_OPAQUE: usize = 64;

/// Longest scheme read back from `://`, in bytes.
const MAX_SCHEME: usize = 32;

/// Most characters of a link read past its start.
const MAX_LINK: usize = 256;

/// Most bytes of a `data:` URL's media type read before its `;`.
const MAX_MEDIA: usize = 128;

/// Lowest Shannon entropy, in bits per character, of an opaque run that
/// is reported: paths and long identifiers stay under it.
const MIN_ENTROPY: f64 = 4.5;

/// The encoded runs in `text`.
pub(super) fn check(text: &str) -> Vec<String> {
    let mut found: Vec<String> = runs(text).filter_map(run).collect();
    if let Some(n) = escapes(text, "%") {
        found.push(format!("{n} percent-encoded bytes in a row"));
    }
    for prefix in ["\\u", "\\x", "&#"] {
        if let Some(n) = escapes(text, prefix) {
            found.push(format!("{n} {prefix} escapes in a row"));
        }
    }
    found
}

/// Maximal runs of base64 or base64url characters.
fn runs(text: &str) -> impl Iterator<Item = &str> {
    // `=` is only padding, so it ends a run: `key=SGVsbG8...` is a word
    // and a run.
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-')))
        .filter(|r| r.len() >= MIN_BASE64)
}

/// Why `run` is encoded, if it is: hex that decodes to text or is longer
/// than a digest; base64 that decodes to text; or a long base64 blob
/// with characters spread widely. A path or an identifier decodes to
/// noise and stays under the blob's entropy.
fn run(run: &str) -> Option<String> {
    if run.chars().all(|c| c.is_ascii_hexdigit()) {
        return hex(run);
    }
    if !mixed(run) {
        return None;
    }
    if let Some(text) = decode(run).filter(|b| printable(b)) {
        return Some(format!(
            "{} characters of base64 that decode to text {}",
            run.len(),
            super::quoted(&String::from_utf8_lossy(&text), 60)
        ));
    }
    (run.len() >= MIN_OPAQUE && entropy(run) >= MIN_ENTROPY)
        .then(|| format!("{} characters of base64", run.len()))
}

/// Why the hex `run` is encoded, if it is: it decodes to text, or it is
/// longer than [`MAX_HEX_DIGEST`].
fn hex(run: &str) -> Option<String> {
    let bytes = hex_bytes(run);
    if printable(&bytes) {
        return Some(format!(
            "{} hex characters that decode to text {}",
            run.len(),
            super::quoted(&String::from_utf8_lossy(&bytes), 60)
        ));
    }
    (run.len() > MAX_HEX_DIGEST).then(|| format!("{} hex characters in a row", run.len()))
}

fn hex_bytes(run: &str) -> Vec<u8> {
    run.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|&[hi, lo]| Some(nibble(hi)? << 4 | nibble(lo)?))
        .collect()
}

/// Every text that `text` holds encoded, for a reader who cannot be
/// cautious about one escape: runs as [`hidden_texts`] finds them, and all
/// escapes, also a single one and the numbers of HTML.
pub(super) fn all_hidden(text: &str) -> Vec<String> {
    let mut found: Vec<String> = runs(text).filter_map(decoded_run).collect();
    if let Some(joined) = without_breaks(text) {
        found.extend(runs(&joined).filter_map(decoded_run));
    }
    if ["%", "\\u", "\\x", "&#"].iter().any(|p| text.contains(p)) {
        let plain = unescaped(text);
        if plain != text {
            found.push(plain);
        }
    }
    found
}

/// The shortest line that goes on in the next one. Mails break base64 after
/// 76 signs, and keys after 64.
const MIN_LINE: usize = 20;

/// `text` without the breaks inside base64 that is written in lines, if it
/// has any. The lines may be set in, as in YAML.
fn without_breaks(text: &str) -> Option<String> {
    let mut joined = String::with_capacity(text.len());
    let mut lines = text.lines().peekable();
    let mut joins = false;
    while let Some(line) = lines.next() {
        let before = joined.ends_with(|c: char| c.is_ascii() && is_base64(c as u8));
        joined.push_str(if before { line.trim_start() } else { line });
        let run = line.bytes().rev().take(MIN_LINE);
        let goes_on = line.len() >= MIN_LINE
            && run.into_iter().all(is_base64)
            && lines
                .peek()
                .is_some_and(|l| l.trim_start().bytes().next().is_some_and(is_base64));
        joins |= goes_on;
        if !goes_on {
            joined.push('\n');
        }
    }
    joins.then_some(joined)
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

/// The text that all of `blob` is in base64, without its line breaks.
pub(super) fn whole(blob: &str) -> Option<String> {
    let kept: String = blob
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();
    let bytes = decode(&kept)?;
    printable(&bytes).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// The text hidden in `text`: each base64 or hex run that decodes to
/// text, and `text` with its escapes decoded when it has a run of them.
/// The phrase checks read these too, so an instruction is found encoded.
pub(super) fn hidden_texts(text: &str) -> Vec<String> {
    let mut found: Vec<String> = runs(text).filter_map(decoded_run).collect();
    let escaped = ["%", "\\u", "\\x"]
        .iter()
        .any(|p| escapes(text, p).is_some());
    if escaped {
        found.push(unescaped(text));
    }
    found
}

fn decoded_run(run: &str) -> Option<String> {
    let bytes = if run.chars().all(|c| c.is_ascii_hexdigit()) {
        hex_bytes(run)
    } else {
        decode(run).filter(|_| mixed(run))?
    };
    printable(&bytes).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// `text` with every `%XX`, `\\xXX`, `\\uXXXX` and `&#NN;` decoded.
fn unescaped(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let (decoded, len) = escape_at(rest);
        match decoded {
            Some(bytes) => out.extend_from_slice(&bytes),
            None => out.extend_from_slice(&rest.as_bytes()[..c.len_utf8()]),
        }
        rest = &rest[len.max(c.len_utf8())..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The bytes of the escape `text` starts with, and its length.
fn escape_at(text: &str) -> (Option<Vec<u8>>, usize) {
    let hex_after = |prefix: &str, digits: usize| {
        let after = text.strip_prefix(prefix)?.get(..digits)?;
        after
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
            .then_some(after)
    };
    if let Some(h) = hex_after("%", 2).or_else(|| hex_after("\\x", 2)) {
        let len = text.find(h).unwrap_or(0) + 2;
        return (Some(hex_bytes(h)), len);
    }
    let Some(h) = hex_after("\\u", 4) else {
        return number_at(text).unwrap_or((None, 0));
    };
    let c = u32::from_str_radix(h, 16).ok().and_then(char::from_u32);
    (c.map(|c| c.to_string().into_bytes()), 6)
}

/// The letter that an HTML number such as `&#73;` or `&#x49;` at the start
/// of `text` names, and its length.
fn number_at(text: &str) -> Option<(Option<Vec<u8>>, usize)> {
    let rest = text.strip_prefix("&#")?;
    let (rest, base) = rest
        .strip_prefix(['x', 'X'])
        .map_or((rest, 10), |hex| (hex, 16));
    let long = rest
        .bytes()
        .take(MAX_NUMBER)
        .take_while(|b| char::from(*b).is_digit(base))
        .count();
    let c = char::from_u32(u32::from_str_radix(&rest[..long], base).ok()?)?;
    let end = usize::from(rest[long..].starts_with(';'));
    let len = text.len() - rest.len() + long + end;
    Some((Some(c.to_string().into_bytes()), len))
}

/// The most digits of an HTML number.
const MAX_NUMBER: usize = 7;

/// A hex digit's value; every caller has checked the digits are hex.
fn nibble(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Whether `run` has upper and lower case and a digit, as base64 of
/// anything but the shortest text does.
fn mixed(run: &str) -> bool {
    let has = |f: fn(&char) -> bool| run.chars().any(|c| f(&c));
    has(char::is_ascii_uppercase) && has(char::is_ascii_lowercase) && has(char::is_ascii_digit)
}

/// Shannon entropy of `text`'s bytes, in bits per byte.
fn entropy(text: &str) -> f64 {
    let mut counts = [0_u32; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = f64::from(u32::try_from(text.len()).unwrap_or(u32::MAX));
    counts
        .iter()
        .filter(|n| **n > 0)
        .map(|n| {
            let p = f64::from(*n) / len;
            -p * p.log2()
        })
        .sum()
}

/// `text` as base64 or base64url (padding already trimmed), if it is.
fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc = 0_u32;
    let mut bits = 0_u32;
    for b in text.bytes() {
        acc = (acc << 6) | u32::from(sextet(b));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}

/// A base64 or base64url character's value. [`runs`] keeps only those
/// characters, so the last arm is `/` or `_`.
const fn sextet(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        _ => 63,
    }
}

/// Whether `bytes` are text: UTF-8 with nine in ten characters printable.
fn printable(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let total = text.chars().count();
    let shown = text
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .count();
    total > 0 && shown * 10 >= total * 9
}

/// The longest run of `prefix` escapes in a row (`%41%42`, `A`,
/// `&#65;`), when it reaches [`MIN_ESCAPES`].
fn escapes(text: &str, prefix: &str) -> Option<usize> {
    let mut best = 0;
    let mut rest = text;
    while let Some(start) = rest.find(prefix) {
        // Past the run just counted: each byte is read once.
        let (n, len) = escapes_at(&rest[start..], prefix);
        best = best.max(n);
        rest = &rest[start + len.max(prefix.len())..];
    }
    (best >= MIN_ESCAPES).then_some(best)
}

/// How many `prefix` escapes `text` starts with, each the prefix and at
/// least two hex digits (or `x` and `;`, for `&#x41;`), and how many
/// bytes they take.
fn escapes_at(text: &str, prefix: &str) -> (usize, usize) {
    let (mut n, mut at) = (0, 0);
    while let Some(after) = text[at..].strip_prefix(prefix) {
        let len = after
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit() || matches!(b, b'x' | b';'))
            .count();
        if len < 2 {
            break;
        }
        n += 1;
        at += prefix.len() + len;
    }
    (n, at)
}

/// The links in `text`: `scheme://...`, `www.` names and `data:` URLs.
pub(super) fn urls(text: &str) -> Vec<String> {
    let mut found = schemes(text);
    found.extend(www(text));
    found.extend(data_urls(text));
    found
}

/// Links with a scheme, `https://...`.
fn schemes(text: &str) -> Vec<String> {
    text.match_indices("://")
        .filter_map(|(i, _)| {
            // A scheme is ASCII, so counting its bytes back from `://`
            // always stops on a character boundary.
            let scheme = text[..i]
                .bytes()
                .rev()
                .take(MAX_SCHEME)
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
                .count();
            (scheme > 0).then(|| link(&text[i - scheme..]))
        })
        .take(super::MAX_FINDINGS)
        .collect()
}

/// Names starting `www.` at the start of a word.
fn www(text: &str) -> Vec<String> {
    let in_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '.');
    text.match_indices("www.")
        .filter(|(i, _)| !text[..*i].ends_with(in_word))
        .map(|(i, _)| link(&text[i..]))
        .take(super::MAX_FINDINGS)
        .collect()
}

/// `data:` URLs: a media type with a `/` and no space, then `;`.
fn data_urls(text: &str) -> Vec<String> {
    let media = |rest: &str| {
        let head = &rest.as_bytes()[..rest.len().min(MAX_MEDIA)];
        head.iter().position(|b| *b == b';').is_some_and(|end| {
            let m = &head[..end];
            m.contains(&b'/') && !m.contains(&b' ')
        })
    };
    text.to_ascii_lowercase()
        .match_indices("data:")
        .filter(|(i, _)| media(&text[i + 5..]))
        .map(|(i, _)| link(&text[i..]))
        .take(super::MAX_FINDINGS)
        .collect()
}

/// The link starting `text`, up to the first space or quote, read at
/// most [`MAX_LINK`] characters ahead.
fn link(text: &str) -> String {
    let window = text
        .char_indices()
        .nth(MAX_LINK)
        .map_or(text, |(i, _)| &text[..i]);
    let end = window
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
        .unwrap_or(window.len());
    format!("a link, {}", super::quoted(&window[..end], 80))
}
