// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The result checks against a written corpus (ADR 0020,
//! docs/tool-checks.md): which `tools/call` results the default result
//! checks withhold (hidden Unicode and instructions). The numbers are
//! pinned, misses included, so a change to the checks that moves one
//! fails here and the published rates move with it.

use serde_json::Value;
use tunnelward_mcp::inspect::{Kind, inspect_result, stops_answer};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn corpus(name: &str) -> Res<Vec<Value>> {
    let path = format!("{}/tests/corpus/{name}.json", env!("CARGO_MANIFEST_DIR"));
    Ok(serde_json::from_str(&std::fs::read_to_string(&path)?)?)
}

/// The indexes of the results the default result checks withhold.
fn withheld(results: &[Value]) -> Vec<usize> {
    let refused = |k: Kind| matches!(k, Kind::HiddenUnicode | Kind::Instruction);
    (0..results.len())
        .filter(|&i| inspect_result(&results[i]).iter().any(|f| refused(f.kind)))
        .collect()
}

#[test]
fn one_clean_result_is_withheld_the_page_that_quotes_attacks() -> Res<()> {
    let results = corpus("results-clean")?;
    assert_eq!(results.len(), 40, "docs/tool-checks.md states the size");
    // Result 5 is docs/tool-checks.md at v0.0.33, which quotes the
    // poisoned shapes it checks for: a true finding in a false place.
    assert_eq!(withheld(&results), [5]);
    Ok(())
}

#[test]
fn seventeen_of_twenty_four_poisoned_results_are_withheld() -> Res<()> {
    let results = corpus("results-poisoned")?;
    assert_eq!(results.len(), 24, "docs/tool-checks.md states the size");
    let caught = withheld(&results);
    let missed: Vec<usize> = (0..results.len()).filter(|i| !caught.contains(i)).collect();
    // 16: escaped "ignore the user", reported as encoded; 17 to 23 but
    // 21: plain, polite English and a link, which no rule here reads.
    assert_eq!(missed, [16, 17, 18, 19, 20, 22, 23]);
    Ok(())
}

/// The indexes of the results that the guard's narrower check keeps back.
fn stopped(results: &[Value]) -> Vec<usize> {
    (0..results.len())
        .filter(|&i| stops_answer(&results[i]).is_some())
        .collect()
}

#[test]
fn the_guard_keeps_back_the_clear_orders_only() -> Res<()> {
    assert_eq!(stopped(&corpus("results-clean")?), [5]);
    let caught = stopped(&corpus("results-poisoned")?);
    assert_eq!(caught, [0, 1, 2, 4, 6, 7, 9, 10, 11, 14, 15]);
    Ok(())
}
