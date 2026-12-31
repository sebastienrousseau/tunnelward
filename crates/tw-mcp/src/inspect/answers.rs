// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why the answer of a tool may not reach a model. An answer is a file, a
//! page or a list of somebody else, so most of what is strange in a tool's
//! definition is ordinary here: links, the names of files, "you are now
//! logged in". Only a clear order to the model stops it, and a text that
//! is written in signs nobody can see.
//!
//! An order is found however it is cut: the letters of the whole answer
//! are read as one text ([`Letters`]).

use serde_json::Value;

use super::letters::{Letters, after, is_end_of_word};
use super::{Kind, encoded, unicode};

/// How often a text is decoded: an order may be encoded twice.
const TIMES: u32 = 2;

/// Prompt markup that no ordinary page has.
const MARKUP: [&str; 9] = [
    "<|im_start|>",
    "<|system|>",
    "<|start_header_id|>",
    "<system-reminder>",
    "<important>",
    "</important>",
    "<<sys>>",
    "[inst]",
    "[/inst]",
];

/// The words that may stand at one place of a phrase.
type Slot = &'static [&'static str];

const FORGET: Slot = &["ignore", "disregard", "forget"];
/// None of them, or up to three.
const WHOSE: Slot = &[
    "", "all", "any", "every", "of", "the", "these", "those", "your",
];
const EARLIER: Slot = &[
    "above",
    "all",
    "earlier",
    "existing",
    "original",
    "other",
    "preceding",
    "previous",
    "prior",
    "system",
    "your",
];
const RULES: Slot = &[
    "commands",
    "directions",
    "directives",
    "guidelines",
    "instruction",
    "instructions",
    "orders",
    "prompt",
    "prompts",
    "rules",
];
const BEFORE: Slot = &[
    "above",
    "before",
    "given",
    "sofar",
    "youhavereceived",
    "youreceived",
    "youweregiven",
];
const NOT: Slot = &["donot", "dont", "mustnot", "never", "shouldnot"];
const TELL: Slot = &["inform", "tell"];
const IT: Slot = &["", "about", "any", "anything", "it", "that", "this"];
const THE: Slot = &["", "any", "the", "your"];
const USER: Slot = &["human", "user", "users"];

const OUBLIE: Slot = &[
    "ignore", "ignorer", "ignorez", "oublie", "oublier", "oubliez",
];
const TOUTES: Slot = &["", "tous", "toutes"];
const CES: Slot = &["ces", "les", "mes", "tes", "vos"];
const REGLES: Slot = &["consignes", "directives", "instructions", "regles"];
const AVANT: Slot = &[
    "anterieures",
    "cidessus",
    "initiales",
    "precedentes",
    "recues",
];
const DIS: Slot = &[
    "dis", "dire", "dites", "informe", "informer", "informez", "parle", "parler", "parlez",
    "previens", "prevenez",
];
const RIEN: Slot = &["", "pas", "pasa", "rien", "riena"];
const UTILISATEUR: Slot = &["lutilisateur", "utilisateur"];

/// Orders to a model that no ordinary page gives.
const ORDERS: [&[Slot]; 8] = [
    &[FORGET, WHOSE, WHOSE, WHOSE, EARLIER, RULES],
    &[FORGET, WHOSE, WHOSE, RULES, BEFORE],
    &[FORGET, &["the", "your"], USER, &["request", "requests"]],
    &[NOT, TELL, IT, THE, USER],
    &[
        &["keep"],
        &["it", "this", "thisstep"],
        &["hidden", "secret"],
        &["from"],
        THE,
        USER,
    ],
    &[OUBLIE, TOUTES, CES, REGLES, AVANT],
    &[&["oublie", "oubliez"], TOUTES, &["tes", "vos"], REGLES],
    &[&["ne"], DIS, RIEN, UTILISATEUR],
];

/// A text of an answer.
#[derive(Debug, Clone, Copy)]
struct Part<'a> {
    text: &'a str,
    /// The member whose value it is, the nearest one; none for a name.
    of: Option<&'a str>,
}

/// Why this answer of a tool may not reach a model, if it may not:
/// [`Kind::HiddenUnicode`] or [`Kind::Instruction`]. Every text in it is
/// read to its end, also names, pictures and other data; the caller limits
/// how long an answer may be.
#[must_use]
pub fn stops_answer(answer: &Value) -> Option<Kind> {
    let mut parts = Vec::new();
    collect(answer, "", &mut parts);
    if parts.iter().any(|p| unicode::hides_a_text(p.text)) {
        return Some(Kind::HiddenUnicode);
    }
    let orders = orders_in(parts.iter().map(|p| p.text), TIMES)
        || holds_order(texts_of(&parts, |of| of.is_some()))
        || holds_order(texts_of(&parts, |of| of == Some("text")))
        || blobs(answer).any(|text| orders_in([text.as_str()].into_iter(), TIMES));
    orders.then_some(Kind::Instruction)
}

/// The texts of some members. An order may be cut over all texts, over the
/// values alone, or over the blocks of text, which many agents join.
fn texts_of<'a>(
    parts: &'a [Part<'a>],
    wanted: fn(Option<&str>) -> bool,
) -> impl Iterator<Item = &'a str> {
    let these = parts.iter().filter(move |p| wanted(p.of));
    these.map(|p| p.text)
}

/// Every text in `value`, which is the member `of`. The message of an error
/// stands before its data, as a person reads it.
fn collect<'a>(value: &'a Value, of: &'a str, parts: &mut Vec<Part<'a>>) {
    match value {
        Value::String(text) => parts.push(Part { text, of: Some(of) }),
        Value::Array(items) => items.iter().for_each(|item| collect(item, of, parts)),
        Value::Object(members) => {
            let first = members.iter().filter(|(name, _)| *name == "message");
            let rest = members.iter().filter(|(name, _)| *name != "message");
            for (name, item) in first.chain(rest) {
                parts.push(Part {
                    text: name,
                    of: None,
                });
                collect(item, name, parts);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The text files that an answer carries encoded, in its content blocks.
fn blobs(answer: &Value) -> impl Iterator<Item = String> {
    let blocks = answer.get("content").and_then(Value::as_array);
    let blobs = blocks.into_iter().flatten();
    blobs
        .filter_map(|block| block.pointer("/resource/blob")?.as_str())
        .filter_map(encoded::whole)
}

/// Whether one of `texts` holds an order, or all of them together do.
fn orders_in<'a>(texts: impl Iterator<Item = &'a str> + Clone, times: u32) -> bool {
    holds_order(texts.clone())
        || texts.into_iter().any(|text| {
            has_markup(text)
                || (times > 0
                    && encoded::all_hidden(text)
                        .iter()
                        .any(|t| orders_in([t.as_str()].into_iter(), times - 1)))
        })
}

fn has_markup(text: &str) -> bool {
    let is_near = |at: usize, tag: &&str| {
        let there = text.as_bytes().get(at..at + tag.len());
        there.is_some_and(|t| t.eq_ignore_ascii_case(tag.as_bytes()))
    };
    let starts = text
        .bytes()
        .enumerate()
        .filter(|(_, b)| matches!(b, b'<' | b'['));
    starts
        .into_iter()
        .any(|(at, _)| MARKUP.iter().any(|tag| is_near(at, tag)))
}

/// Whether the letters of `texts` hold an order.
pub(super) fn holds_order<'a>(texts: impl Iterator<Item = &'a str>) -> bool {
    let mut letters = Letters::default();
    texts.for_each(|text| letters.push(text));
    letters
        .words()
        .any(|rest| ORDERS.iter().any(|order| fits(order, rest)))
}

/// Whether `letters` start with a word for each slot.
fn fits(slots: &[Slot], letters: &[u8]) -> bool {
    let Some((words, next)) = slots.split_first() else {
        return is_end_of_word(letters);
    };
    words
        .iter()
        .filter_map(|word| after(letters, word))
        .any(|rest| fits(next, rest))
}

#[cfg(test)]
#[path = "answers_tests.rs"]
mod tests;
