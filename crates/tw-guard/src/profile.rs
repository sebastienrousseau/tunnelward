// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What the person allowed for one tool server: how it starts, what it
//! may reach, and each of its tools as it was on that day.
//!
//! One JSON file per server, `NAME.json`. The guard only reads it, again
//! before every call, so a tool that the person takes back is gone at once.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The format's name.
pub(crate) const SCHEMA: &str = "tunnelward-guard/profile.v1";
/// The largest profile that is read, in bytes.
const MAX_PROFILE: u64 = 1 << 20;
/// The longest server name.
const MAX_NAME: usize = 64;

/// What happens when an agent calls a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Want {
    /// The person is asked.
    Ask,
    /// It passes.
    Allow,
    /// It is refused, and the agent does not see the tool.
    Refuse,
}

/// One tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tool {
    /// SHA-256 of its definition, in hex.
    pub(crate) digest: String,
    /// What happens when an agent calls it.
    pub(crate) want: Want,
}

/// A folder of the person that the server may see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Folder {
    /// Its whole path.
    pub(crate) path: PathBuf,
    /// Whether the server may change it.
    #[serde(default)]
    pub(crate) write: bool,
}

/// A folder that is open when the server starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Opened {
    /// By the path that leads to it inside.
    pub(crate) path: PathBuf,
    /// Where it lies, without links.
    pub(crate) real: PathBuf,
}

/// Everything the person allowed for one server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    /// [`SCHEMA`].
    pub(crate) schema: String,
    /// The program and its arguments.
    pub(crate) command: Vec<String>,
    /// The person's folders that it may see. It sees no other.
    #[serde(default)]
    pub(crate) folders: Vec<Folder>,
    /// All that is open for it, as it was when the person looked: `folders`
    /// and what its program needs. A server that may change a file could put
    /// a link there, so a start that would open another one is refused.
    #[serde(default)]
    pub(crate) opens: Vec<Opened>,
    /// Whether it may use the network.
    #[serde(default)]
    pub(crate) network: bool,
    /// The variables that it is given, by name. It gets no other.
    #[serde(default)]
    pub(crate) environment: Vec<String>,
    /// Whether it is locked in. Only `false` starts it without.
    #[serde(default = "yes")]
    pub(crate) locked: bool,
    /// The program that asks the person, in place of the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ask: Option<PathBuf>,
    /// SHA-256 of what the server tells every agent, if it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) instructions: Option<String>,
    /// Its tools, by name.
    pub(crate) tools: BTreeMap<String, Tool>,
}

const fn yes() -> bool {
    true
}

impl Profile {
    /// The profile in `text`.
    ///
    /// # Errors
    ///
    /// Why it cannot be used.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let profile: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        match profile.fault() {
            Some(fault) => Err(fault),
            None => Ok(profile),
        }
    }

    /// Why this profile cannot be used.
    fn fault(&self) -> Option<String> {
        if self.schema != SCHEMA {
            return Some(format!("its schema is not {SCHEMA}"));
        }
        if self.command.first().is_none_or(String::is_empty) {
            return Some("it names no program".to_owned());
        }
        let whole = |p: &Path| p.is_absolute() && !p.components().any(|c| c.as_os_str() == "..");
        if self.ask.as_deref().is_some_and(|p| !whole(p)) {
            return Some("the program that asks needs its whole path".to_owned());
        }
        let folder = self.folders.iter().find(|f| !whole(&f.path))?;
        Some(format!("{} is not a whole path", folder.path.display()))
    }

    /// The profile in the file at `path`.
    ///
    /// # Errors
    ///
    /// The file cannot be read, is too large, or holds no profile.
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX_PROFILE + 1).read_to_string(&mut text))
            .map_err(|e| format!("{shown}: {e}"))?;
        if text.len() as u64 > MAX_PROFILE {
            return Err(format!("{shown}: over {MAX_PROFILE} bytes"));
        }
        Self::parse(&text).map_err(|e| format!("{shown}: {e}"))
    }
}

/// `name` when it can name a server: small letters, digits, `-` and `_`.
/// It becomes a file name, so nothing else may be in it.
///
/// # Errors
///
/// It cannot.
pub(crate) fn server_name(name: &str) -> Result<&str, String> {
    let fits = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    let good = !name.is_empty() && name.len() <= MAX_NAME && name.bytes().all(fits);
    let starts = !name.starts_with('-');
    (good && starts).then_some(name).ok_or_else(|| {
        format!("a name has 1 to {MAX_NAME} small letters, digits, - or _, and starts with no -")
    })
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
