// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The checks on a `tools/call` result (ADR 0020).

use serde_json::Value;

use super::{Finding, Walk, pointer_token};

/// Every finding in the text of a `tools/call` result: its content
/// blocks, `structuredContent` and every other member, keys included.
///
/// Binary data is not text and is not read: the `data` of an `image` or
/// `audio` block and the `blob` of an embedded resource. Their MIME
/// types and every other member still are.
#[must_use]
pub fn inspect_result(result: &Value) -> Vec<Finding> {
    let mut walk = Walk::default();
    let mut at = String::new();
    let Value::Object(members) = result else {
        walk.value(result, &mut at, 0);
        return walk.findings;
    };
    for (key, item) in members {
        pointer_token(key, &mut at);
        walk.text(key, &at);
        match (key.as_str(), item) {
            ("content", Value::Array(blocks)) => walk.blocks(blocks, &mut at),
            _ => walk.value(item, &mut at, 1),
        }
        at.clear();
    }
    walk.findings
}

impl Walk {
    fn blocks(&mut self, blocks: &[Value], at: &mut String) {
        for (i, block) in blocks.iter().enumerate() {
            let len = at.len();
            at.push('/');
            at.push_str(&i.to_string());
            let binary = match block.get("type").and_then(Value::as_str) {
                Some("image" | "audio") => "data",
                _ => "",
            };
            self.members(block, binary, at, 2);
            at.truncate(len);
        }
    }

    /// `value`'s members, but `skip`; an embedded `resource` without
    /// its `blob`.
    fn members(&mut self, value: &Value, skip: &str, at: &mut String, depth: usize) {
        let Value::Object(members) = value else {
            return self.value(value, at, depth);
        };
        for (key, item) in members.iter().filter(|(k, _)| *k != skip) {
            let len = at.len();
            pointer_token(key, at);
            self.text(key, at);
            if key == "resource" {
                self.members(item, "blob", at, depth + 1);
            } else {
                self.value(item, at, depth + 1);
            }
            at.truncate(len);
        }
    }
}

#[cfg(test)]
#[path = "results_tests.rs"]
mod tests;
