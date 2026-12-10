// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What a connector-signed answer costs (ADR 0023): with `[answers]`
//! set, the connector hashes the request and the answer and signs both
//! digests for every `tools/call` it answers whole, so the time is added
//! to each signed answer; the agent pays the check.

use std::time::Instant;

use tunnelward_crypto::composite::SigningKey;
use tunnelward_mcp::answer::{self, Answer};

use crate::setup::Res;

/// Answers per run.
const PER_RUN: u32 = 200;
/// Runs per size.
const RUNS: usize = 5;
/// Answer sizes measured: a small result, a large one, and the default
/// limit above which answers go unsigned (`[answers] max_bytes`).
const SIZES: [usize; 3] = [1024, 64 * 1024, 1024 * 1024];

/// One row: the answer's size in bytes, microseconds to sign one and to
/// check one, and the token's length.
pub(crate) type Row = (usize, f64, f64, usize);

/// A `tools/call` like an agent's.
const REQUEST: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_balance","arguments":{"account":"A-1"}}}"#;

/// `RUNS` rows for an answer of `size` bytes.
fn rows(key: &SigningKey, size: usize) -> Res<Vec<Row>> {
    let public = key.public_key();
    let body = vec![b'x'; size];
    let mut rows = Vec::new();
    for _ in 0..RUNS {
        let mut token = String::new();
        let started = Instant::now();
        for _ in 0..PER_RUN {
            let said = Answer::new(
                Some("01JC0000000000000000000000".into()),
                REQUEST,
                &body,
                200,
            );
            token = answer::sign(key, &said)?;
        }
        let signing = started.elapsed() / PER_RUN;
        let started = Instant::now();
        for _ in 0..PER_RUN {
            answer::check(&public, &token, REQUEST, &body)?;
        }
        let checking = started.elapsed() / PER_RUN;
        rows.push((size, micros(signing), micros(checking), token.len()));
    }
    Ok(rows)
}

/// Every size's rows.
pub(crate) fn run() -> Res<Vec<Row>> {
    let (key, _) = SigningKey::generate()?;
    let mut all = Vec::new();
    for size in SIZES {
        all.extend(rows(&key, size)?);
    }
    Ok(all)
}

fn micros(d: std::time::Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

/// The rows as Markdown.
pub(crate) fn report(rows: &[Row]) {
    println!("## Connector-signed answers: signing and checking one (ADR 0023)\n");
    println!("| Answer | Sign | Check | Header |");
    println!("| ---: | ---: | ---: | ---: |");
    for (size, sign, check, len) in rows {
        println!(
            "| {} KiB | {sign:.0} µs | {check:.0} µs | {len} B |",
            size / 1024
        );
    }
    println!();
}
