// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! A dispute bundle: what proves, to someone without the log, that the
//! gateway recorded one request as it says. It holds the request's line
//! and every line after it up to the checkpoint that signs them, as
//! written, and the request's `tw-receipt` when the client kept one.
//!
//! Anyone with the gateway's published public key checks it offline
//! ([`check`]): the lines chain (each names the hash of the one before,
//! `seq` counts up), the last is a checkpoint that key signed, and the
//! receipt, if any, is signed too, names the same request and is the one
//! whose digest the entry recorded. The key is never taken from the
//! bundle: the person checking supplies the one they trust.
//!
//! The lines between the request and its checkpoint are other entries,
//! with addresses already pseudonyms and bodies only digests; they are
//! what the chain needs, at most a checkpoint interval of them
//! (`checkpoint_every`, 1,000 lines by default).

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::receipt::{self, Receipt};
use crate::{Entry, RequestEntry, b64, chain};

/// The format this version writes and reads.
pub const FORMAT: &str = "tunnelward-dispute/1";
/// The most lines a bundle holds: ten times the default checkpoint
/// interval.
pub const MAX_LINES: usize = 10_000;

/// A dispute bundle, as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Bundle {
    /// [`FORMAT`].
    pub format: String,
    /// The request it is about.
    pub request_id: String,
    /// The request's line, the lines after it, and the checkpoint that
    /// signs them, each exactly as the log holds it.
    pub lines: Vec<String>,
    /// The request's `tw-receipt`, when the client kept it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

/// What a bundle that checks proves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Checked {
    /// The request's entry.
    pub entry: RequestEntry,
    /// Its line's `seq`.
    pub seq: u64,
    /// When it was written, in milliseconds since 1970.
    pub time: u64,
    /// The `seq` of the checkpoint that signs it.
    pub checkpoint_seq: u64,
    /// The id of the key that signed that checkpoint.
    pub key_id: String,
    /// The receipt, when the bundle has one.
    pub receipt: Option<Receipt>,
}

/// Builds the bundle for `request_id` from the log at `path`.
///
/// # Errors
///
/// The log cannot be read, has no such request, or no checkpoint signs
/// the request yet (the next one comes within the checkpoint interval).
pub fn bundle(path: &Path, request_id: &str, receipt: Option<String>) -> Result<Bundle, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let lines = signed_run(BufReader::new(file), request_id)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Bundle {
        format: FORMAT.to_owned(),
        request_id: request_id.to_owned(),
        lines,
        receipt: receipt.map(|r| r.trim().to_owned()),
    })
}

/// The request's line and the lines after it, through the first
/// checkpoint.
fn signed_run(reader: impl BufRead, request_id: &str) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| e.to_string())?;
        if lines.is_empty() && !is_request(&line, request_id) {
            continue;
        }
        if lines.len() == MAX_LINES {
            return Err(format!(
                "no checkpoint within {MAX_LINES} lines of request {request_id}"
            ));
        }
        let checkpoint = kind(&line) == Some("checkpoint");
        lines.push(line);
        if checkpoint {
            return Ok(lines);
        }
    }
    Err(if lines.is_empty() {
        format!("no request {request_id}")
    } else {
        format!("no checkpoint signs request {request_id} yet: try again after the next one")
    })
}

/// Checks `bundle` against the gateway's public keys `keys`.
///
/// # Errors
///
/// Why the bundle does not prove what it claims.
pub fn check(bundle: &Bundle, keys: &[Vec<u8>]) -> Result<Checked, String> {
    if bundle.format != FORMAT {
        return Err(format!("format {:?}, not {FORMAT:?}", bundle.format));
    }
    if bundle.lines.len() > MAX_LINES {
        return Err(format!("more than {MAX_LINES} lines"));
    }
    let (first, rest) = bundle
        .lines
        .split_first()
        .ok_or("the bundle has no lines")?;
    let (entry, seq, time) = request_line(first, &bundle.request_id)?;
    let (checkpoint_seq, key_id) = walk(first, rest, seq, keys)?;
    let receipt = match &bundle.receipt {
        Some(text) => Some(receipt_for(text, &entry, keys)?),
        None => None,
    };
    Ok(Checked {
        entry,
        seq,
        time,
        checkpoint_seq,
        key_id,
        receipt,
    })
}

/// The request entry in the bundle's first line, its `seq` and `time`.
fn request_line(line: &str, request_id: &str) -> Result<(RequestEntry, u64, u64), String> {
    let value: Value = serde_json::from_str(line).map_err(|_| "line 1 is not JSON".to_owned())?;
    let number = |field: &str| value.get(field).and_then(Value::as_u64);
    let (Some(seq), Some(time)) = (number("seq"), number("time")) else {
        return Err("line 1 has no seq or time".to_owned());
    };
    let Ok(Entry::Request(entry)) = serde_json::from_value::<Entry>(value) else {
        return Err("line 1 is not a request entry".to_owned());
    };
    if entry.request_id != request_id {
        return Err(format!(
            "line 1 is request {}, not {request_id}",
            entry.request_id
        ));
    }
    Ok((*entry, seq, time))
}

/// Follows the chain from `first` through `rest`; the last line must be
/// the only checkpoint, signed by one of `keys`. Its `seq` and key id.
fn walk(first: &str, rest: &[String], seq: u64, keys: &[Vec<u8>]) -> Result<(u64, String), String> {
    let mut prev = chain::hash_line(first.as_bytes());
    for (n, line) in rest.iter().enumerate() {
        let number = n + 2;
        let value: Value =
            serde_json::from_str(line).map_err(|_| format!("line {number} is not JSON"))?;
        let expected = seq + n as u64 + 1;
        if value.get("seq").and_then(Value::as_u64) != Some(expected) {
            return Err(format!("line {number}: seq is not {expected}"));
        }
        if value.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(format!("line {number} does not follow the line before"));
        }
        let last = n + 1 == rest.len();
        let checkpoint = value.get("kind").and_then(Value::as_str) == Some("checkpoint");
        match (checkpoint, last) {
            (true, true) => return signed(&value, expected, &prev, keys),
            (true, false) => return Err(format!("line {number} is a checkpoint before the end")),
            (false, true) => return Err("no checkpoint ends the bundle".to_owned()),
            (false, false) => prev = chain::hash_line(line.as_bytes()),
        }
    }
    Err("no checkpoint ends the bundle".to_owned())
}

/// Checks the checkpoint `value` at `seq`, after the line hashing to
/// `prev`.
fn signed(value: &Value, seq: u64, prev: &str, keys: &[Vec<u8>]) -> Result<(u64, String), String> {
    let id = value.get("key").and_then(Value::as_str).unwrap_or("");
    let public = keys
        .iter()
        .find(|k| chain::key_id(k) == id)
        .ok_or_else(|| format!("the checkpoint is signed by key {id}, which was not given"))?;
    let time = value.get("time").and_then(Value::as_u64).unwrap_or(0);
    let signature = value
        .get("sig")
        .and_then(Value::as_str)
        .and_then(b64::decode)
        .unwrap_or_default();
    if chain::verify(public, seq, prev, time, &signature) {
        Ok((seq, id.to_owned()))
    } else {
        Err("the checkpoint's signature does not verify".to_owned())
    }
}

/// The receipt in `text`, if one of `keys` signed it, it names `entry`'s
/// request, and its digest is the one `entry` recorded.
fn receipt_for(text: &str, entry: &RequestEntry, keys: &[Vec<u8>]) -> Result<Receipt, String> {
    let receipt = keys
        .iter()
        .find_map(|k| receipt::verify(k, text).ok())
        .ok_or("the receipt is not signed by any key given")?;
    if receipt.request_id != entry.request_id {
        return Err(format!(
            "the receipt is for request {}, not {}",
            receipt.request_id, entry.request_id
        ));
    }
    if entry.receipt.as_deref() != Some(crate::digest(text.trim().as_bytes()).as_str()) {
        return Err("the entry recorded a different receipt".to_owned());
    }
    Ok(receipt)
}

fn kind(line: &str) -> Option<&'static str> {
    let value: Value = serde_json::from_str(line).ok()?;
    match value.get("kind")?.as_str()? {
        "checkpoint" => Some("checkpoint"),
        "request" => Some("request"),
        _ => None,
    }
}

fn is_request(line: &str, request_id: &str) -> bool {
    kind(line) == Some("request")
        && serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|v| v.get("request_id")?.as_str().map(|id| id == request_id))
            .unwrap_or(false)
}
