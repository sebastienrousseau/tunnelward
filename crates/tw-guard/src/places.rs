// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Where the guard keeps its files, by the XDG base directories, and how
//! it writes them: for this person only, whole or not at all.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use tunnelward_crypto::composite::SigningKey;

/// The largest key file, in bytes. A key is about 5 KB.
const MAX_KEY: u64 = 1 << 16;

/// The guard's folders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Places {
    /// The person's own folder.
    pub(crate) home: PathBuf,
    /// Profiles.
    pub(crate) config: PathBuf,
    /// A home for each locked server.
    pub(crate) data: PathBuf,
    /// Logs and the key that signs them.
    pub(crate) state: PathBuf,
    /// One file for each guard that runs.
    pub(crate) running: PathBuf,
}

impl Places {
    /// The folders that the variables name, which `var` reads.
    ///
    /// # Errors
    ///
    /// `HOME` is not a whole path.
    pub(crate) fn find(var: impl Fn(&str) -> Option<PathBuf>) -> Result<Self, String> {
        let whole = |name: &str| var(name).filter(|p| p.is_absolute());
        let home = whole("HOME").ok_or("HOME names no folder")?;
        let own = |name: &str, usual: &str| {
            let base = whole(name).unwrap_or_else(|| home.join(usual));
            base.join("tunnelward/guard")
        };
        let state = own("XDG_STATE_HOME", ".local/state");
        let running = whole("XDG_RUNTIME_DIR").map_or_else(
            || state.join("running"),
            |base| base.join("tunnelward-guard"),
        );
        Ok(Self {
            config: own("XDG_CONFIG_HOME", ".config"),
            data: own("XDG_DATA_HOME", ".local/share"),
            state,
            running,
            home,
        })
    }

    /// The profile of the server `name`.
    pub(crate) fn profile(&self, name: &str) -> PathBuf {
        self.config.join(format!("{name}.json"))
    }

    /// The key that signs the logs. It is made at first use.
    ///
    /// # Errors
    ///
    /// The key cannot be read or written.
    pub(crate) fn key(&self) -> Result<SigningKey, String> {
        let path = self.state.join("key");
        let shown = |e: String| format!("{}: {e}", path.display());
        let is_new = |e: &std::io::Error| e.kind() == ErrorKind::NotFound;
        let mut read = read_key(&path);
        if read.as_ref().is_err_and(is_new) {
            let (_, bytes) = SigningKey::generate().map_err(|e| e.to_string())?;
            keep(&path, &bytes, false)?;
            // Another guard may have been first: its key counts.
            read = read_key(&path);
        }
        let bytes = read.map_err(|e| shown(e.to_string()))?;
        SigningKey::from_bytes(&bytes).map_err(|e| shown(e.to_string()))
    }
}

fn read_key(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_KEY).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Makes the folder `path`, for this person only.
///
/// # Errors
///
/// It cannot be made.
pub(crate) fn make(path: &Path) -> Result<(), String> {
    let mut builder = DirBuilder::new();
    let made = builder.recursive(true).mode(0o700).create(path);
    made.map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes `bytes` to `path`, whole or not at all. Without `replace`, a
/// file that is there already stays.
///
/// # Errors
///
/// They cannot be written.
pub(crate) fn keep(path: &Path, bytes: &[u8], replace: bool) -> Result<(), String> {
    let shown = |e: std::io::Error| format!("{}: {e}", path.display());
    make(path.parent().unwrap_or(Path::new("/")))?;
    let part = path.with_extension(format!("part-{}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let written = options.open(&part).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()?;
        if replace {
            return std::fs::rename(&part, path);
        }
        match std::fs::hard_link(&part, path) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => Err(e),
            _ => Ok(()),
        }
    });
    let _gone = std::fs::remove_file(&part);
    written.map_err(shown)
}

/// Writes `bytes` to `path` and holds the file for as long as the returned
/// one is open. The system lets go of it also when this program is killed.
/// It is held before it has its name, so nobody ever finds it free.
///
/// # Errors
///
/// It cannot be written or held.
pub(crate) fn hold(path: &Path, bytes: &[u8]) -> Result<File, String> {
    let new = path.with_extension("new");
    keep(&new, bytes, true)?;
    let held = File::open(&new).and_then(|file| {
        file.try_lock()?;
        std::fs::rename(&new, path)?;
        Ok(file)
    });
    held.map_err(|e| format!("{}: {e}", path.display()))
}

/// Whether a running program holds the file at `path`.
pub(crate) fn is_held(path: &Path) -> bool {
    File::open(path)
        .is_ok_and(|file| matches!(file.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

#[cfg(test)]
#[path = "places_tests.rs"]
mod tests;
