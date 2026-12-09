// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A result finding as a connector reports it to the gateway (ADR 0020,
//! amended for 0.0.36), so the gateway can write it to the audit log:
//! one [`HEADER`] value per finding on the answer, a JSON object in
//! printable ASCII naming the tool, the kind, where, and whether the
//! result was withheld. Never the text found.
//!
//! ```
//! use tunnelward_mcp::inspect::{Kind, Reported};
//!
//! let reported = Reported {
//!     tool: "météo".into(),
//!     kind: Kind::Instruction,
//!     at: "/content/0/text".into(),
//!     withheld: true,
//! };
//! let value = reported.encode();
//! assert!(value.bytes().all(|b| (b' '..=b'~').contains(&b)));
//! assert_eq!(Reported::decode(&value), Some(reported));
//! ```

use std::fmt::Write as _;

use serde::Deserialize;
use serde_json::json;

use super::Kind;

/// The answer header carrying one finding per value.
pub const HEADER: &str = "tw-result-finding";

/// Most findings a connector reports on one answer; the first ones are
/// kept, withheld ones first.
pub const MAX_REPORTED: usize = 16;

/// Most bytes of a tool name or a pointer reported; longer ones are cut
/// at a character boundary, so one value stays a few hundred bytes.
pub const MAX_FIELD: usize = 256;

/// One finding in one tool's result, as reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reported {
    /// The tool called, as the agent named it.
    pub tool: String,
    /// What was found.
    pub kind: Kind,
    /// Where, as a JSON pointer into the result; empty for the whole.
    pub at: String,
    /// Whether the result was withheld from the agent.
    pub withheld: bool,
}

impl Reported {
    /// The header value: JSON with every character outside printable
    /// ASCII escaped, and the tool and pointer cut to [`MAX_FIELD`].
    #[must_use]
    pub fn encode(&self) -> String {
        let value = json!({
            "tool": cut(&self.tool),
            "kind": self.kind.as_str(),
            "at": cut(&self.at),
            "withheld": self.withheld,
        });
        ascii(&value.to_string())
    }

    /// A header value read back; `None` when it is not one.
    #[must_use]
    pub fn decode(text: &str) -> Option<Self> {
        let wire: Wire = serde_json::from_str(text).ok()?;
        let kind = Kind::ALL.into_iter().find(|k| k.as_str() == wire.kind)?;
        Some(Self {
            tool: wire.tool,
            kind,
            at: wire.at,
            withheld: wire.withheld,
        })
    }
}

/// A header value's fields, as read.
#[derive(Deserialize)]
struct Wire {
    tool: String,
    kind: String,
    at: String,
    withheld: bool,
}

/// `text` cut to at most [`MAX_FIELD`] bytes, at a character boundary.
fn cut(text: &str) -> &str {
    let mut end = text.len().min(MAX_FIELD);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// JSON text with every character outside printable ASCII written as
/// `\uXXXX`. Outside strings JSON is ASCII already, so the result is
/// the same JSON value.
fn ascii(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
            continue;
        }
        let mut units = [0_u16; 2];
        for unit in c.encode_utf16(&mut units) {
            let _ = write!(out, "\\u{unit:04x}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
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
}
