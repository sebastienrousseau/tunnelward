// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `--flag value` pairs and positional arguments, checked against what a
//! command accepts.

use std::collections::HashMap;

/// A command line that does not fit the command.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UsageError(pub(crate) String);

/// The parsed arguments of one command.
#[derive(Debug, Default)]
pub(crate) struct Args {
    flags: HashMap<String, String>,
    pub(crate) positional: Vec<String>,
}

impl Args {
    /// Parses `args`, accepting only the flags in `known`, each once and
    /// each with a value.
    pub(crate) fn parse(args: &[String], known: &[&str]) -> Result<Self, UsageError> {
        let mut parsed = Self::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            let Some(flag) = arg.strip_prefix("--") else {
                parsed.positional.push(arg.clone());
                continue;
            };
            if !known.contains(&flag) {
                return Err(UsageError(format!("unknown option '--{flag}'")));
            }
            let value = rest
                .next()
                .ok_or_else(|| UsageError(format!("'--{flag}' needs a value")))?;
            if parsed
                .flags
                .insert(flag.to_owned(), value.clone())
                .is_some()
            {
                return Err(UsageError(format!("'--{flag}' given twice")));
            }
        }
        Ok(parsed)
    }

    /// The value of `--flag`, if given.
    pub(crate) fn get(&self, flag: &str) -> Option<&str> {
        self.flags.get(flag).map(String::as_str)
    }

    /// The value of `--flag` parsed as `T`.
    pub(crate) fn parsed<T: std::str::FromStr>(&self, flag: &str) -> Result<Option<T>, UsageError> {
        self.get(flag)
            .map(|v| {
                v.parse()
                    .map_err(|_| UsageError(format!("'--{flag}': cannot use {v:?}")))
            })
            .transpose()
    }
}

#[cfg(test)]
#[path = "args_tests.rs"]
mod tests;
