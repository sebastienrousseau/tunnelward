// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Logs a `Sink` writes, shared by the search and dispute tests.

use std::path::{Path, PathBuf};

use tunnelward_audit::{Call, Entry, RequestEntry, Settings, Sink, receipt};
use tunnelward_crypto::composite::SigningKey;

pub(crate) fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tw-search-{name}-{}-{}",
        std::process::id(),
        tunnelward_audit::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| unreachable!("{e:?}"));
    dir
}

pub(crate) fn keypair() -> (SigningKey, Vec<u8>) {
    let (key, _) = SigningKey::generate().unwrap_or_else(|e| unreachable!("{e:?}"));
    let public = key.public_key();
    (key, public)
}

/// Request `n`: every third refused with TW-P001 and risk 80, tools
/// alternate between `read` and `write`, client `agent-{n % 2}`.
pub(crate) fn request(n: u64) -> RequestEntry {
    let mut entry = RequestEntry::default();
    entry.request_id = format!("R{n}");
    entry.method = "POST".into();
    entry.path = if n.is_multiple_of(2) {
        "/mcp/files".into()
    } else {
        "/mcp/mail".into()
    };
    entry.client = "c1".into();
    entry.client_id = Some(format!("agent-{}", n % 2));
    entry.evidence = "declared".into();
    entry.calls = vec![Call {
        method: "tools/call".into(),
        tool: Some(if n.is_multiple_of(2) {
            "read".into()
        } else {
            "write".into()
        }),
        arguments: None,
    }];
    if n.is_multiple_of(3) {
        entry.decision = "refused".into();
        entry.error = Some("TW-P001".into());
        entry.status = 403;
        entry.risk = Some(80);
    } else {
        entry.decision = "forwarded".into();
        entry.status = 200;
        entry.risk = Some(10);
    }
    entry
}

/// Writes `entries` requests, a checkpoint every `every` lines; with
/// `close`, a last checkpoint signs the tail. Returns R0's receipt.
pub(crate) fn write(
    path: &Path,
    key: SigningKey,
    entries: u64,
    every: u64,
    close: bool,
) -> Option<String> {
    let mut settings = Settings::new(path.to_owned(), key, [7; 32]);
    settings.checkpoint_every = every;
    settings.receipts = true;
    let sink = Sink::open(settings).unwrap_or_else(|e| unreachable!("{e:?}"));
    let mut first = None;
    for n in 0..entries {
        let mut entry = request(n);
        let text = sink.receipt(&receipt::Receipt::from_entry(&entry));
        if let Some(text) = &text {
            entry.receipt = Some(tunnelward_audit::digest(text.as_bytes()));
        }
        if n == 0 {
            first = text;
        }
        sink.record(Entry::Request(Box::new(entry)), None);
    }
    if close {
        sink.close();
    } else {
        // Let the writer drain without the closing checkpoint.
        std::thread::sleep(std::time::Duration::from_millis(300));
        std::mem::forget(sink);
    }
    first
}
