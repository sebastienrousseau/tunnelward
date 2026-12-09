// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Feeds arbitrary text to the tool-metadata checks (ADR 0019). They
//! must never panic, report at most `MAX_FINDINGS`, and say what they
//! found in printable ASCII only, so a log line never carries the hidden
//! text it reports; a name they accept has an ASCII key that is its own
//! key. Text that parses as JSON is read as a `tools/call` result too
//! (ADR 0020), under the same rules.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tunnelward_mcp::inspect::{Finding, MAX_FINDINGS, inspect_result, inspect_text, name_key};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    printable(&inspect_text(text));
    if let Ok(result) = serde_json::from_str(text) {
        printable(&inspect_result(&result));
    }
    if let Ok(key) = name_key(text) {
        assert!(key.is_ascii());
        assert_eq!(name_key(&key).as_deref(), Ok(key.as_str()));
    }
});

fn printable(found: &[Finding]) {
    assert!(found.len() <= MAX_FINDINGS);
    for f in found {
        assert!(
            f.detail.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
            "unprintable detail: {:?}",
            f.detail
        );
    }
}
