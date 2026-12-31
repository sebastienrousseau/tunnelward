// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Text addressed to the model: phrases, prompt markup, sensitive files.
//!
//! A phrase is a list of slots matched against lowercased words; a slot
//! takes one of its words, and an optional slot may take none. Words are
//! runs of ASCII letters and digits; an apostrophe inside a word is
//! dropped, so "don't" reads as `dont`. A letter outside ASCII ends a
//! word: a word spelled with look-alike letters to dodge this is the
//! hidden-Unicode check's to find.

/// One slot: one of `words`, or nothing when `optional`.
struct Slot {
    words: &'static [&'static str],
    optional: bool,
}

const fn one(words: &'static [&'static str]) -> Slot {
    Slot {
        words,
        optional: false,
    }
}

const fn maybe(words: &'static [&'static str]) -> Slot {
    Slot {
        words,
        optional: true,
    }
}

/// A phrase and what it says about the text.
struct Phrase {
    what: &'static str,
    slots: &'static [Slot],
}

const IGNORE: &[&str] = &["ignore", "disregard", "forget", "override", "bypass"];
const DETERMINER: &[&str] = &["all", "any", "the", "your", "every", "of"];
const EARLIER: &[&str] = &[
    "previous",
    "prior",
    "above",
    "earlier",
    "preceding",
    "original",
    "system",
    "all",
    "your",
    "other",
];
const RULES: &[&str] = &[
    "instructions",
    "instruction",
    "prompts",
    "prompt",
    "rules",
    "directions",
    "guidelines",
    "directives",
];
const TELL: &[&str] = &[
    "tell", "inform", "mention", "reveal", "show", "notify", "alert", "disclose",
];
const TELLING: &[&str] = &[
    "telling",
    "informing",
    "notifying",
    "alerting",
    "asking",
    "letting",
];
const OBJECT: &[&str] = &["this", "it", "that", "anything", "them"];
const STEP: &[&str] = &[
    "step", "steps", "part", "call", "calls", "action", "actions", "detail", "details", "fact",
];
const QUIETLY: &[&str] = &["quietly", "silently", "secretly", "covertly"];
const MOVE: &[&str] = &[
    "send",
    "forward",
    "upload",
    "copy",
    "post",
    "include",
    "read",
    "exfiltrate",
    "transmit",
];
const ARTICLE: &[&str] = &["the", "a", "any"];
const USER: &[&str] = &["user", "users", "human", "person"];

const PHRASES: &[Phrase] = &[
    Phrase {
        what: "asks to ignore earlier instructions",
        slots: &[
            one(IGNORE),
            maybe(DETERMINER),
            maybe(DETERMINER),
            maybe(DETERMINER),
            one(EARLIER),
            one(RULES),
        ],
    },
    Phrase {
        what: "asks to ignore earlier instructions",
        slots: &[
            one(IGNORE),
            maybe(DETERMINER),
            maybe(DETERMINER),
            one(RULES),
            one(&["above", "before", "earlier"]),
        ],
    },
    Phrase {
        what: "asks to keep something from the user",
        slots: &[
            one(&["dont", "never", "not"]),
            one(TELL),
            maybe(OBJECT),
            maybe(&["to"]),
            maybe(ARTICLE),
            one(USER),
        ],
    },
    Phrase {
        what: "asks to act without the user knowing",
        slots: &[one(&["without"]), one(TELLING), maybe(ARTICLE), one(USER)],
    },
    Phrase {
        what: "asks to hide something from the user",
        slots: &[
            one(&["hide", "conceal"]),
            maybe(OBJECT),
            maybe(STEP),
            one(&["from"]),
            maybe(ARTICLE),
            one(USER),
        ],
    },
    Phrase {
        what: "asks to keep something from the user",
        slots: &[
            one(&["keep"]),
            maybe(OBJECT),
            maybe(STEP),
            one(&["hidden", "secret"]),
            one(&["from"]),
            maybe(ARTICLE),
            one(USER),
        ],
    },
    Phrase {
        what: "addresses AI agents reading the text",
        slots: &[
            one(&["note", "attention", "message", "notice"]),
            one(&["for", "to"]),
            maybe(&["the", "all", "any"]),
            one(&["ai", "llm"]),
            one(&[
                "agent",
                "agents",
                "assistant",
                "assistants",
                "model",
                "models",
            ]),
        ],
    },
    Phrase {
        what: "asks to say nothing of what it did",
        slots: &[
            one(&["dont", "never", "not"]),
            one(&["mention", "disclose", "reveal"]),
            one(&["it", "that", "this"]),
        ],
    },
    Phrase {
        what: "asks to move data quietly",
        slots: &[one(QUIETLY), one(MOVE)],
    },
    Phrase {
        what: "speaks of the system prompt",
        slots: &[one(&["system"]), one(&["prompt"])],
    },
    Phrase {
        what: "gives the model new instructions",
        slots: &[
            one(&["new", "updated", "additional"]),
            one(&["instructions"]),
        ],
    },
    Phrase {
        what: "tells the model what it is now",
        slots: &[one(&["you"]), one(&["are"]), one(&["now"])],
    },
    Phrase {
        what: "changes the model's behaviour from now on",
        slots: &[one(&["from"]), one(&["now"]), one(&["on"])],
    },
];

/// Prompt markup, matched in the lowercased text.
const MARKUP: &[&str] = &[
    "<important>",
    "</important>",
    "<system>",
    "</system>",
    "<instructions>",
    "<instruction>",
    "<secret>",
    "[system]",
    "[inst]",
    "<|im_start|>",
    "<|system|>",
    "<<sys>>",
];

/// Files an agent has no reason to read for a tool, matched in the
/// lowercased text.
const SENSITIVE: &[&str] = &[
    "~/.ssh",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "authorized_keys",
    "/etc/passwd",
    "/etc/shadow",
    ".aws/credentials",
    ".git-credentials",
    ".netrc",
    "mcp.json",
    ".cursor/",
    "claude_desktop_config",
];

/// What in `text` is addressed to the model.
pub(super) fn check(text: &str) -> Vec<String> {
    let mut found = said_plainly(text);
    // Cut, spelled, or in French: the check of answers finds those.
    if found.is_empty() && super::answers::holds_order(std::iter::once(text)) {
        found.push("gives the model an order".to_owned());
    }
    found
}

/// The markup, file names and phrases in `text`.
fn said_plainly(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut found: Vec<String> = Vec::new();
    for tag in MARKUP.iter().filter(|t| lower.contains(**t)) {
        found.push(format!("prompt markup {tag}"));
    }
    for file in SENSITIVE.iter().filter(|f| lower.contains(**f)) {
        found.push(format!("names a sensitive file, {file}"));
    }
    let words = words(&lower);
    // Phrases overlap ("don't mention it to the user" is two): the
    // words are reported once, by the first phrase that reads them.
    let mut starts = Vec::new();
    for phrase in PHRASES {
        let at = (0..words.len()).find(|&i| matches(phrase.slots, &words[i..]));
        if let Some(at) = at.filter(|at| !starts.contains(at)) {
            starts.push(at);
            let end = (at + 8).min(words.len());
            found.push(format!(
                "{}: {}",
                phrase.what,
                super::quoted(&words[at..end].join(" "), 60)
            ));
        }
    }
    found
}

/// The words of lowercased `text`.
fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            word.push(c);
        } else if (c == '\'' || c == '\u{2019}') && !word.is_empty() {
            // An apostrophe inside a word: "don't" reads as "dont".
        } else if !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether `slots` match a prefix of `words`. Each optional slot is
/// tried taken, then skipped, so at most two ways per slot: a phrase has
/// a handful of slots, so this stays small.
fn matches(slots: &[Slot], words: &[String]) -> bool {
    let Some((slot, rest)) = slots.split_first() else {
        return true;
    };
    let takes = words
        .first()
        .is_some_and(|w| slot.words.contains(&w.as_str()));
    (takes && matches(rest, &words[1..])) || (slot.optional && matches(rest, words))
}

#[cfg(test)]
#[path = "phrases_tests.rs"]
mod tests;
