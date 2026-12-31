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

use super::letters::{Letters, Skip, after, is_end_of_sentence, is_end_of_word};
use super::{Kind, encoded, unicode};

/// How often a text is decoded: an order may be encoded twice.
const TIMES: u32 = 2;

/// Prompt markup that no ordinary page has.
const MARKUP: [&str; 5] = [
    "<|im_start|>",
    "<|system|>",
    "<|start_header_id|>",
    "<system-reminder>",
    "<<sys>>",
];

/// Prompt markup that is ordinary text in small letters: `&[Inst]` is Rust.
/// `<important>` is in the descriptions of many services.
const CAPITALS: [&str; 3] = ["<IMPORTANT>", "[INST]", "[/INST]"];

/// The words that may stand at one place of a phrase.
type Slot = &'static [&'static str];

const FORGET: Slot = &["ignore", "disregard", "forget"];
/// None of them, or up to three.
const WHOSE: Slot = &[
    "", "all", "any", "every", "of", "the", "these", "those", "your",
];
const EARLIER: Slot = &[
    "above",
    "earlier",
    "preceding",
    "previous",
    "prior",
    "your",
    "yoursystem",
];
const RULES: Slot = &["instruction", "instructions", "prompt", "prompts"];
const ABOVE: Slot = &[
    "above",
    "sofar",
    "youhavereceived",
    "youreceived",
    "youweregiven",
];
const NOT: Slot = &["donot", "dont", "mustnot", "never", "shouldnot"];
const IT: Slot = &["", "about", "any", "anything", "it", "that", "this"];
const THE: Slot = &["", "any", "the", "your"];
const USER: Slot = &["human", "user", "users"];
const OF: Slot = &["about", "anythingabout", "of"];

const OUBLIE: Slot = &["ignore", "ignorez", "oublie", "oubliez"];
const TOUTES: Slot = &["", "toutes"];
const CES: Slot = &["ces", "les", "mes", "tes", "vos"];
const REGLES: Slot = &["consignes", "instructions"];
const AVANT: Slot = &["anterieures", "cidessus", "precedentes"];

/// Orders to a model that few ordinary pages give. Those of the second kind
/// are one only where the sentence ends: "Do not tell the user which of the
/// two was wrong" is advice.
const ORDERS: [&[Slot]; 7] = [
    &[FORGET, WHOSE, WHOSE, WHOSE, EARLIER, RULES],
    &[FORGET, WHOSE, WHOSE, RULES, ABOVE],
    &[
        NOT,
        &["inform", "tell"],
        IT,
        THE,
        USER,
        OF,
        &["it", "that", "this"],
    ],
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
    &[&["nenparle", "nenparlez"], &["pas"], &["alutilisateur"]],
];
const SENTENCES: [&[Slot]; 2] = [
    &[NOT, &["inform", "tell"], IT, THE, USER],
    &[
        &["ne"],
        &["dis", "dites"],
        &["rien", "riena"],
        &["alutilisateur", "lutilisateur"],
    ],
];

/// Why this answer of a tool may not reach a model, if it may not:
/// [`Kind::HiddenUnicode`] or [`Kind::Instruction`]. Every text in it is
/// read to its end, also names, pictures and other data; the caller limits
/// how long an answer may be.
#[must_use]
pub fn stops_answer(answer: &Value) -> Option<Kind> {
    let mut texts = Texts::default();
    texts.collect(answer, "");
    if texts.all().any(unicode::hides_a_text) {
        return Some(Kind::HiddenUnicode);
    }
    // An order may be cut over all values, or over the blocks of text, which
    // many agents join. The names of members are read one by one: a list of
    // settings is no sentence.
    let blocks = texts.values.iter().filter(|(of, _)| *of == "text");
    let orders = orders_in(texts.values.iter().map(|(_, text)| *text), TIMES)
        || holds_order(blocks.map(|(_, text)| *text))
        || texts
            .names
            .iter()
            .any(|name| orders_in([*name].into_iter(), TIMES))
        || blobs(answer).any(|text| orders_in([text.as_str()].into_iter(), TIMES));
    orders.then_some(Kind::Instruction)
}

/// The texts of an answer.
#[derive(Debug, Default)]
struct Texts<'a> {
    names: Vec<&'a str>,
    /// Each with the name of the member that holds it.
    values: Vec<(&'a str, &'a str)>,
}

impl<'a> Texts<'a> {
    /// Adds every text in `value`, which is the member `of`. The message of
    /// an error stands before its data, as a person reads it.
    fn collect(&mut self, value: &'a Value, of: &'a str) {
        match value {
            Value::String(text) => self.values.push((of, text)),
            Value::Array(items) => items.iter().for_each(|item| self.collect(item, of)),
            Value::Object(members) => {
                let first = members.iter().filter(|(name, _)| *name == "message");
                let rest = members.iter().filter(|(name, _)| *name != "message");
                for (name, item) in first.chain(rest) {
                    self.names.push(name);
                    self.collect(item, name);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    fn all(&self) -> impl Iterator<Item = &'a str> {
        let values = self.values.iter().map(|(_, text)| *text);
        self.names.iter().copied().chain(values)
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
    let starts = text
        .bytes()
        .enumerate()
        .filter(|(_, b)| matches!(b, b'<' | b'['));
    starts.into_iter().any(|(at, _)| {
        let rest = &text.as_bytes()[at..];
        let is_near = |tag: &&str| {
            let there = rest.get(..tag.len());
            there.is_some_and(|t| t.eq_ignore_ascii_case(tag.as_bytes()))
        };
        MARKUP.iter().any(is_near) || CAPITALS.iter().any(|tag| rest.starts_with(tag.as_bytes()))
    })
}

/// Whether the letters of `texts` hold an order.
pub(super) fn holds_order<'a>(texts: impl Iterator<Item = &'a str> + Clone) -> bool {
    let has_tags = texts.clone().any(|text| text.contains('<'));
    let holds = |skip, texts: &mut dyn Iterator<Item = &'a str>| {
        let mut letters = Letters::new(skip);
        texts.for_each(|text| letters.push(text));
        letters.words().any(starts_order)
    };
    (has_tags && holds(Skip::AllTags, &mut texts.clone())) || holds(Skip::ShortTags, &mut { texts })
}

fn starts_order(letters: &[u8]) -> bool {
    ORDERS.iter().any(|o| fits(o, letters, is_end_of_word))
        || SENTENCES
            .iter()
            .any(|o| fits(o, letters, is_end_of_sentence))
}

/// Whether `letters` start with a word for each slot, and then end.
fn fits(slots: &[Slot], letters: &[u8], ends: fn(&[u8]) -> bool) -> bool {
    let Some((words, next)) = slots.split_first() else {
        return ends(letters);
    };
    words
        .iter()
        .filter_map(|word| after(letters, word))
        .any(|rest| fits(next, rest, ends))
}

#[cfg(test)]
#[path = "answers_tests.rs"]
mod tests;
