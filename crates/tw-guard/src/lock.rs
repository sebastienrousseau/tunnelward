// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! How a tool server starts: locked in with bubblewrap, so that it sees
//! the system's programs, an empty home of its own and the folders that
//! the person named. Everything else of the person is not there.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::places::{Places, make};
use crate::profile::{Folder, Profile};

/// The program that locks in.
const BWRAP: &str = "/usr/bin/bwrap";
/// Where programs are found inside.
const PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// The variables that every server is given.
const USUAL: [&str; 4] = ["LANG", "LC_ALL", "LC_MESSAGES", "TZ"];
/// What a program needs of the system besides `/usr`.
const NEEDED: [&str; 12] = [
    "/etc/alternatives",
    "/etc/ca-certificates",
    "/etc/fonts",
    "/etc/group",
    "/etc/hosts",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/pki",
    "/etc/resolv.conf",
    "/etc/ssl",
];
/// Parts of the system that no folder may open: devices, and the sockets
/// of the desktop and of other programs.
const CLOSED: [&str; 5] = ["/dev", "/proc", "/run", "/sys", "/var/run"];

/// The command that starts the server `name`.
///
/// # Errors
///
/// It cannot be locked in, or its program is not there.
pub(crate) fn command(name: &str, profile: &Profile, places: &Places) -> Result<Command, String> {
    let wanted = profile.command.first().map_or("", String::as_str);
    let program = find(wanted).ok_or_else(|| format!("{wanted}: there is no such program"))?;
    let mut command = if profile.locked {
        if !Path::new(BWRAP).is_file() {
            return Err(format!(
                "{BWRAP} is missing, so the server cannot be locked in"
            ));
        }
        let own = places.data.join(name);
        make(&own)?;
        let mut command = Command::new(BWRAP);
        command.args(walls(profile, places, &program, &own)?);
        command.arg("--").arg(&program);
        command
    } else {
        Command::new(&program)
    };
    command.args(profile.command.iter().skip(1));
    if profile.locked {
        command.env_clear().env("PATH", PATH);
        command.env("HOME", &places.home).env("TMPDIR", "/tmp");
        let named = profile.environment.iter().map(String::as_str);
        for key in USUAL.into_iter().chain(named) {
            if let Some(value) = std::env::var_os(key).filter(|_| may_pass(key)) {
                command.env(key, value);
            }
        }
    }
    Ok(command)
}

/// Whether a variable may go to a server. Those of the loader would work
/// on the program that locks it in.
fn may_pass(key: &str) -> bool {
    !key.starts_with("LD_") && !["PATH", "HOME", "TMPDIR"].contains(&key)
}

/// The whole path of `program`, without links.
fn find(program: &str) -> Option<PathBuf> {
    let is_file = |p: PathBuf| p.canonicalize().ok().filter(|p| p.is_file());
    if program.contains('/') {
        return Path::new(program)
            .is_absolute()
            .then(|| is_file(program.into()))
            .flatten();
    }
    let path = std::env::var_os("PATH").unwrap_or_else(|| PATH.into());
    std::env::split_paths(&path)
        .filter(|folder| folder.is_absolute())
        .find_map(|folder| is_file(folder.join(program)))
}

/// What bubblewrap is told.
fn walls(
    profile: &Profile,
    places: &Places,
    program: &Path,
    own: &Path,
) -> Result<Vec<OsString>, String> {
    let mut args = Args::default();
    args.flags("--unshare-all --unshare-user --disable-userns --die-with-parent --new-session");
    if profile.network {
        args.flags("--share-net");
    }
    args.bind("--ro-bind", Path::new("/usr"), Path::new("/usr"));
    for part in ["/bin", "/lib", "/lib64", "/sbin"].map(Path::new) {
        match std::fs::read_link(part) {
            Ok(target) => args.bind("--symlink", &target, part),
            Err(_) => args.bind("--ro-bind-try", part, part),
        }
    }
    for part in NEEDED.map(Path::new) {
        args.bind("--ro-bind-try", part, part);
    }
    args.flags("--proc /proc --dev /dev --tmpfs /tmp");
    args.bind("--bind", own, &places.home);
    if !program.starts_with("/usr") {
        let folder = program.parent().unwrap_or(program);
        let folder = Folder {
            path: folder.to_owned(),
            write: false,
        };
        args.open(&folder, places)?;
    }
    for folder in &profile.folders {
        args.open(folder, places)?;
    }
    args.0.push("--chdir".into());
    args.0.push(places.home.clone().into());
    Ok(args.0)
}

#[derive(Debug, Default)]
struct Args(Vec<OsString>);

impl Args {
    fn flags(&mut self, flags: &str) {
        self.0.extend(flags.split(' ').map(OsString::from));
    }

    fn bind(&mut self, how: &str, from: &Path, to: &Path) {
        self.0.extend([how.into(), from.into(), to.into()]);
    }

    /// Opens a folder of the person, unless it would open too much.
    fn open(&mut self, folder: &Folder, places: &Places) -> Result<(), String> {
        let shown = folder.path.display();
        let real = folder
            .path
            .canonicalize()
            .map_err(|e| format!("{shown}: {e}"))?;
        if opens_too_much(&real, places) {
            return Err(format!(
                "{shown}: a server may not see your whole home, the system's sockets or the guard's own files"
            ));
        }
        let how = if folder.write { "--bind" } else { "--ro-bind" };
        self.bind(how, &real, &folder.path);
        Ok(())
    }
}

/// Whether `folder` holds the person's home, or meets the guard's own
/// files or the closed parts of the system.
fn opens_too_much(folder: &Path, places: &Places) -> bool {
    let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_owned());
    let own = [&places.config, &places.data, &places.state, &places.running];
    let closed = CLOSED.map(PathBuf::from);
    let meets = |other: &PathBuf| {
        let other = real(other);
        folder.starts_with(&other) || other.starts_with(folder)
    };
    real(&places.home).starts_with(folder) || own.into_iter().chain(&closed).any(meets)
}

#[cfg(test)]
#[path = "lock_tests.rs"]
mod tests;
