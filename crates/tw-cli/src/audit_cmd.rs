// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `tunnelward audit`: keygen, verify, export, search and dispute.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use tunnelward_audit::dispute::{self, Bundle};
use tunnelward_audit::search::{self, Query};

use crate::args::{Args, UsageError};
use crate::{Outcome, audit, devcert};

/// The largest dispute bundle `audit dispute verify` reads, in bytes.
const MAX_BUNDLE: u64 = 64 << 20;

const SEARCH_FLAGS: &[&str] = &[
    "key", "request", "decision", "tool", "finding", "client", "path", "error", "min-risk",
    "since", "until", "limit",
];

fn usage() -> UsageError {
    UsageError("usage: tunnelward audit keygen|verify|export|search|dispute (see --help)".into())
}

/// Runs `tunnelward audit ...`.
pub(crate) fn command(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, flags(args.first().map(String::as_str)))?;
    let words: Vec<&str> = args.positional.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["keygen"] => keygen(&args),
        ["verify", log] => verify(&args, log),
        ["export", log] => audit::export(Path::new(log)).map_err(Outcome::Failed),
        ["search", log] => search(&args, log),
        ["dispute", "verify", bundle] => dispute_verify(&args, bundle),
        ["dispute", log] => dispute(&args, log),
        _ => Err(usage().into()),
    }
}

/// The flags `subcommand` accepts.
fn flags(subcommand: Option<&str>) -> &'static [&'static str] {
    match subcommand {
        Some("keygen") => &["out"],
        Some("search") => SEARCH_FLAGS,
        Some("dispute") => &["key", "request", "receipt", "out"],
        _ => &["key"],
    }
}

fn keygen(args: &Args) -> Result<(), Outcome> {
    let out = args.get("out").ok_or_else(usage)?;
    let (public, pseudonym) = audit::keygen(Path::new(out)).map_err(Outcome::Failed)?;
    println!("{out}\n{}\n{}", public.display(), pseudonym.display());
    Ok(())
}

fn key_paths(args: &Args) -> Result<Vec<PathBuf>, UsageError> {
    let keys = args.get("key").ok_or_else(usage)?;
    Ok(keys.split(',').map(PathBuf::from).collect())
}

fn keys(args: &Args) -> Result<Vec<Vec<u8>>, Outcome> {
    audit::public_keys(&key_paths(args)?).map_err(Outcome::Failed)
}

fn verify(args: &Args, log: &str) -> Result<(), Outcome> {
    let report = audit::verify_log(Path::new(log), &key_paths(args)?).map_err(Outcome::Failed)?;
    println!("{report}");
    Ok(())
}

/// `--flag` as milliseconds since 1970, from an RFC 3339 time.
fn time(args: &Args, flag: &str) -> Result<Option<u64>, UsageError> {
    args.get(flag)
        .map(|text| {
            tunnelward_attest::parse_rfc3339(text)
                .map(|secs| secs.saturating_mul(1000))
                .ok_or_else(|| UsageError(format!("'--{flag}': {text:?} is not an RFC 3339 time")))
        })
        .transpose()
}

fn query(args: &Args) -> Result<Query, UsageError> {
    let text = |flag: &str| args.get(flag).map(str::to_owned);
    let mut query = Query::default();
    query.request_id = text("request");
    query.decision = text("decision");
    query.tool = text("tool");
    query.finding = text("finding");
    query.client_id = text("client");
    query.path = text("path");
    query.error = text("error");
    query.min_risk = args.parsed("min-risk")?;
    query.since = time(args, "since")?;
    query.until = time(args, "until")?;
    query.limit = args.parsed("limit")?.unwrap_or(0);
    Ok(query)
}

/// `ms` since 1970 as RFC 3339 UTC, to the millisecond.
pub(crate) fn rfc3339(ms: u64) -> String {
    let secs = ms / 1000;
    let (year, month, day) = devcert::civil(secs / 86_400);
    let day_secs = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        day_secs / 3600,
        day_secs / 60 % 60,
        day_secs % 60,
        ms % 1000
    )
}

/// One hit as a JSON line: the entry as the log holds it, with its
/// `seq`, its time in RFC 3339 and whether a checkpoint signs it.
pub(crate) fn hit_json(hit: &search::Hit) -> Value {
    let mut value = serde_json::to_value(&hit.entry).unwrap_or(Value::Null);
    if let Value::Object(fields) = &mut value {
        fields.insert("seq".into(), hit.seq.into());
        fields.insert("time".into(), rfc3339(hit.time).into());
        fields.insert("signed".into(), hit.signed.into());
    }
    value
}

fn search(args: &Args, log: &str) -> Result<(), Outcome> {
    let query = query(args)?;
    let found = search::search(Path::new(log), &keys(args)?, &query).map_err(Outcome::Failed)?;
    for hit in &found.hits {
        println!("{}", hit_json(hit));
    }
    let signed = found
        .report
        .signed_through
        .map_or_else(|| "nothing".to_owned(), |s| format!("seq {s}"));
    eprintln!(
        "{log}: verifies, signed through {signed}; {} matched, newest {} shown",
        found.matched,
        found.hits.len()
    );
    Ok(())
}

fn dispute(args: &Args, log: &str) -> Result<(), Outcome> {
    let (Some(request), Some(out)) = (args.get("request"), args.get("out")) else {
        return Err(usage().into());
    };
    let keys = keys(args)?;
    let receipt = args
        .get("receipt")
        .map(audit::receipt_text)
        .transpose()
        .map_err(Outcome::Failed)?;
    let bundle = dispute::bundle(Path::new(log), request, receipt).map_err(Outcome::Failed)?;
    // Never hand out a bundle that would not check.
    let checked = dispute::check(&bundle, &keys).map_err(Outcome::Failed)?;
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| Outcome::Failed(e.to_string()))?;
    write_new(Path::new(out), &text).map_err(Outcome::Failed)?;
    println!(
        "{out}: request {request}, line seq {}, signed by the checkpoint at seq {} (key {}){}",
        checked.seq,
        checked.checkpoint_seq,
        checked.key_id,
        if checked.receipt.is_some() {
            ", with its receipt"
        } else {
            ""
        }
    );
    Ok(())
}

/// Writes `text` to a new file at `path`, never over one.
fn write_new(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(file, "{text}").map_err(|e| format!("{}: {e}", path.display()))
}

fn read_bundle(path: &Path) -> Result<Bundle, String> {
    let shown = path.display();
    let file = std::fs::File::open(path).map_err(|e| format!("{shown}: {e}"))?;
    let mut text = String::new();
    file.take(MAX_BUNDLE + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{shown}: {e}"))?;
    if text.len() as u64 > MAX_BUNDLE {
        return Err(format!("{shown}: larger than {} MiB", MAX_BUNDLE >> 20));
    }
    serde_json::from_str(&text).map_err(|e| format!("{shown}: not a dispute bundle: {e}"))
}

fn dispute_verify(args: &Args, bundle: &str) -> Result<(), Outcome> {
    let keys = keys(args)?;
    let read = read_bundle(Path::new(bundle)).map_err(Outcome::Failed)?;
    let checked =
        dispute::check(&read, &keys).map_err(|e| Outcome::Failed(format!("{bundle}: {e}")))?;
    let proof = json!({
        "request_id": checked.entry.request_id,
        "seq": checked.seq,
        "time": rfc3339(checked.time),
        "checkpoint_seq": checked.checkpoint_seq,
        "key": checked.key_id,
        "receipt": checked.receipt.is_some(),
        "entry": checked.entry,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&proof).unwrap_or_default()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_print_as_rfc_3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_796_766_813_250), "2026-12-08T21:53:33.250Z");
        let back = tunnelward_attest::parse_rfc3339("2026-12-08T21:53:33Z");
        assert_eq!(back, Some(1_796_766_813));
    }
}
