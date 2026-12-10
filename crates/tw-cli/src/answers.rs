// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Answers the connector signs (ADR 0023): its `[answers]` section, and
//! `tunnelward answer keygen` and `answer verify`.
//!
//! ```toml
//! [answers]                 # sign every answer to a tools/call held whole
//! key = "answers.key"       # from `tunnelward answer keygen --out answers.key`
//! # max_bytes = 1048576     # longer answers go unsigned
//! ```
//!
//! The key is the connector's own, apart from its TLS identity. Agents
//! get its public half (`answers.key.pub`) from the server's owner, never
//! from the gateway, and check each answer with it.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use tunnelward_connector::AnswerSigner;
use tunnelward_mcp::answer;

use crate::Outcome;
use crate::args::{Args, UsageError};
use crate::config::Problems;

/// `[answers]` in a connector's file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Section {
    key: PathBuf,
    max_bytes: Option<usize>,
}

/// The signer `section` asks for, if any, its key read from a path
/// relative to `base`; `None` with the reason added to `problems`.
pub(crate) fn check(
    base: &Path,
    section: Option<&Section>,
    problems: &mut Problems,
) -> Option<AnswerSigner> {
    let section = section?;
    let path = crate::config::resolve(base, &section.key);
    let key = crate::audit::signing_key(&path)
        .map_err(|e| problems.push(format!("[answers] key: {e}")))
        .ok()?;
    let signer = AnswerSigner::new(key);
    match section.max_bytes {
        Some(0) => {
            problems.push("[answers] max_bytes: at least 1".into());
            None
        }
        Some(max) => Some(signer.with_max_bytes(max)),
        None => Some(signer),
    }
}

fn usage() -> UsageError {
    UsageError(
        "usage: tunnelward answer keygen --out <file> | answer verify --key <file.pub> \
         --request <file> --answer <file> <token | file | ->"
            .into(),
    )
}

/// `answer keygen` and `answer verify`.
pub(crate) fn command(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["out", "key", "request", "answer"])?;
    match args.positional.as_slice() {
        [command] if command == "keygen" => {
            let out = args.get("out").ok_or_else(usage)?;
            let public = crate::providers::keygen(Path::new(out)).map_err(Outcome::Failed)?;
            say!(
                "{out}: the connector's answer key; agents check answers with {}",
                public.display()
            );
            Ok(())
        }
        [command, token] if command == "verify" => {
            let (Some(key), Some(request), Some(answer)) =
                (args.get("key"), args.get("request"), args.get("answer"))
            else {
                return Err(usage().into());
            };
            let said = verify(Path::new(key), Path::new(request), Path::new(answer), token)
                .map_err(Outcome::Failed)?;
            say!("{said}");
            Ok(())
        }
        _ => Err(usage().into()),
    }
}

/// Checks a token (text, a file holding one, or `-`) against the public
/// key in `key` and the bodies in `request` and `answer`; what it says,
/// as JSON.
pub(crate) fn verify(
    key: &Path,
    request: &Path,
    answer: &Path,
    token: &str,
) -> Result<String, String> {
    let public = crate::audit::public_keys(&[key.to_owned()])?.remove(0);
    let read = |path: &Path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let text = crate::audit::receipt_text(token)?;
    let said = answer::check(&public, &text, &read(request)?, &read(answer)?)
        .map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&said).map_err(|e| e.to_string())
}

#[cfg(test)]
#[path = "answers_tests.rs"]
mod tests;
