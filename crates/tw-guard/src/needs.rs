// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What a program that is not the system's needs beside itself: the
//! environment of a Python project, the Python or Node that runs it, and
//! that one's library. Nothing here changes a file.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};

/// The most links that lead from one to the next.
const MAX_LINKS: usize = 8;
/// The most of a first line that is read.
const FIRST_LINE: u64 = 256;
/// Where a locked server finds programs.
pub(crate) const PATH: [&str; 3] = ["/usr/local/bin", "/usr/bin", "/bin"];

/// A folder that a program needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Part {
    /// Without links.
    pub(crate) real: PathBuf,
    /// By the path that leads to it inside.
    pub(crate) seen: PathBuf,
}

/// The folders of the program that is named `named` and lies at `real`, and
/// the folder in which its own programs are found.
///
/// # Errors
///
/// It runs with a program that a locked server does not have.
pub(crate) fn of(named: &Path, real: &Path) -> Result<(Vec<Part>, Option<PathBuf>), String> {
    let mut parts = Parts::default();
    if let Some(environment) = environment(named).or_else(|| environment(real)) {
        parts.add(&environment, &environment);
        parts.on_the_way(&environment.join("bin/python"));
    }
    if named.starts_with(folder_of(real)) || parts.shows(named) {
        parts.on_the_way(named);
    }
    parts.add(folder_of(real), folder_of(real));
    let Some(runner) = runner(real).filter(|name| !is_of_the_system(name)) else {
        return Ok((parts.0, None));
    };
    let beside = folder_of(named);
    if !beside.join(&runner).is_file() {
        return Err(format!(
            "{}: it runs with `{runner}`, which a locked server does not have",
            named.display()
        ));
    }
    parts.on_the_way(&beside.join(&runner));
    let modules = beside.with_file_name("lib").join("node_modules");
    if real.starts_with(&modules) {
        parts.add(&modules, &modules);
    }
    Ok((parts.0, Some(beside.to_owned())))
}

pub(crate) fn folder_of(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

/// The environment of a Python project in whose `bin` the program lies.
fn environment(program: &Path) -> Option<PathBuf> {
    let all = folder_of(folder_of(program));
    all.join("pyvenv.cfg").is_file().then(|| all.to_owned())
}

/// The program that the first line of a script asks for by its name, such as
/// `node` in `#!/usr/bin/env node`.
fn runner(script: &Path) -> Option<String> {
    let mut line = Vec::new();
    let file = std::fs::File::open(script).ok()?.take(FIRST_LINE);
    BufReader::new(file).read_until(b'\n', &mut line).ok()?;
    let line = std::str::from_utf8(&line).ok()?.strip_prefix("#!")?;
    let mut words = line.split_whitespace();
    let is_env = Path::new(words.next()?).file_name() == Some(OsStr::new("env"));
    let is_name = |word: &&str| !word.starts_with('-') && !word.contains('=');
    words
        .find(is_name)
        .filter(|name| is_env && !name.contains('/'))
        .map(str::to_owned)
}

fn is_of_the_system(name: &str) -> bool {
    PATH.iter()
        .any(|folder| Path::new(folder).join(name).exists())
}

#[derive(Debug, Default)]
struct Parts(Vec<Part>);

impl Parts {
    /// Adds a folder, unless it is the system's or lies in one that is there.
    fn add(&mut self, real: &Path, seen: &Path) {
        let Ok(real) = real.canonicalize() else {
            return;
        };
        if !real.starts_with("/usr") && !self.shows(seen) {
            // One that was added before may lie in this one.
            self.0.retain(|part| !part.seen.starts_with(seen));
            let seen = seen.to_owned();
            self.0.push(Part { real, seen });
        }
    }

    /// Whether `path` is inside already.
    fn shows(&self, path: &Path) -> bool {
        self.0.iter().any(|part| path.starts_with(&part.seen))
    }

    /// Adds each folder on the way from the link `named` to its program, by
    /// the path that leads there, and the libraries beside it.
    fn on_the_way(&mut self, named: &Path) {
        let (mut at, mut seen) = (named.to_owned(), named.to_owned());
        for _ in 0..=MAX_LINKS {
            self.with_libraries(folder_of(&at), folder_of(&seen));
            let Ok(target) = std::fs::read_link(&at) else {
                break;
            };
            // The system goes from where the link really lies.
            let Ok(from) = folder_of(&at).canonicalize() else {
                return;
            };
            seen = without_dots(&folder_of(&seen).join(&target));
            at = from.join(target);
        }
        if let Ok(real) = named.canonicalize() {
            self.with_libraries(folder_of(&real), folder_of(&real));
        }
    }

    /// Adds the folder `bin`, and beside it only what is the library of a
    /// Python: the person may keep other things there.
    fn with_libraries(&mut self, bin: &Path, seen: &Path) {
        self.add(bin, seen);
        for name in ["lib", "lib64"] {
            let library = folder_of(bin).join(name);
            if bin.ends_with("bin") && is_of_python(&library) {
                self.add(&library, &folder_of(seen).join(name));
            }
        }
    }
}

/// Whether `folder` holds the library that comes with a Python, and not only
/// what a person added to one.
fn is_of_python(folder: &Path) -> bool {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    entries
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("python3"))
        .any(|entry| entry.path().join("os.py").is_file())
}

/// `path` without `.` and `..`.
fn without_dots(path: &Path) -> PathBuf {
    let mut plain = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                plain.pop();
            }
            Component::CurDir => {}
            other => plain.push(other),
        }
    }
    plain
}

#[cfg(test)]
#[path = "needs_tests.rs"]
mod tests;
