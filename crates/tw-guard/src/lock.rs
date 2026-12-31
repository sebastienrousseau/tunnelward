// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! How a tool server starts: locked in with bubblewrap, so that it sees
//! the system's programs, an empty home of its own and the folders that
//! the person named. Everything else of the person is not there.

use std::ffi::OsString;
use std::io::ErrorKind;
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
/// of the desktop and of other programs. `/tmp` as a whole has some too.
const CLOSED: [&str; 7] = [
    "/dev",
    "/proc",
    "/run",
    "/sys",
    "/tmp/.ICE-unix",
    "/tmp/.X11-unix",
    "/var/run",
];

/// A program that was found.
#[derive(Debug, PartialEq, Eq)]
struct Program {
    /// By the name that the person gave it. Some programs read it to know
    /// what they are, such as the Python of a project.
    named: PathBuf,
    /// Without links.
    real: PathBuf,
}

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
        forget_link(&program, places, &own)?;
        let mut command = Command::new(BWRAP);
        command.args(walls(profile, places, &program, &own)?);
        command.arg("--").arg(&program.named);
        command
    } else {
        Command::new(&program.named)
    };
    command.args(profile.command.iter().skip(1));
    if profile.locked {
        surround(&mut command, profile, places);
    }
    Ok(command)
}

/// Removes what lies in the server's own home at the place of its program:
/// the link of an earlier start, whose target may have moved, or a file by
/// which a server would keep the next one from starting.
fn forget_link(program: &Program, places: &Places, own: &Path) -> Result<(), String> {
    let Ok(inside) = program.named.strip_prefix(&places.home) else {
        return Ok(());
    };
    if inside.components().count() != 1 {
        return Ok(());
    }
    let link = own.join(inside);
    let gone = match std::fs::symlink_metadata(&link) {
        Ok(found) if found.is_dir() => std::fs::remove_dir_all(&link),
        Ok(_) => std::fs::remove_file(&link),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    gone.map_err(|e| format!("{}: {e}", link.display()))
}

/// Gives a locked server only the usual variables and those of its profile.
fn surround(command: &mut Command, profile: &Profile, places: &Places) {
    command.env_clear().env("PATH", PATH);
    command.env("HOME", &places.home).env("TMPDIR", "/tmp");
    let named = profile.environment.iter().map(String::as_str);
    for key in USUAL.into_iter().chain(named) {
        if let Some(value) = std::env::var_os(key).filter(|_| may_pass(key)) {
            command.env(key, value);
        }
    }
}

/// Whether a variable may go to a server. Those of the loader would work
/// on the program that locks it in.
fn may_pass(key: &str) -> bool {
    !key.starts_with("LD_") && !["PATH", "HOME", "TMPDIR"].contains(&key)
}

/// The program that `wanted` names.
fn find(wanted: &str) -> Option<Program> {
    if wanted.contains('/') {
        return program_at(Path::new(wanted));
    }
    let path = std::env::var_os("PATH").unwrap_or_else(|| PATH.into());
    std::env::split_paths(&path).find_map(|folder| program_at(&folder.join(wanted)))
}

/// The program at `path`, if there is one.
fn program_at(path: &Path) -> Option<Program> {
    let real = path.canonicalize().ok().filter(|p| p.is_file())?;
    let folder = path.parent().filter(|_| path.is_absolute())?;
    let named = folder.canonicalize().ok()?.join(path.file_name()?);
    Some(Program { named, real })
}

/// What bubblewrap is told.
fn walls(
    profile: &Profile,
    places: &Places,
    program: &Program,
    own: &Path,
) -> Result<Vec<OsString>, String> {
    let mut args = Args::default();
    args.flags("--unshare-all --unshare-user --disable-userns --die-with-parent --new-session");
    if profile.network {
        args.flags("--share-net");
    }
    args.system();
    args.flags("--proc /proc --dev /dev --tmpfs /tmp");
    args.bind("--bind", own, &places.home);
    args.program(program, places)?;
    for folder in &profile.folders {
        args.open(folder, places)?;
    }
    args.0.push("--chdir".into());
    args.0.push(places.home.clone().into());
    Ok(args.0)
}

fn folder_of(path: &Path) -> PathBuf {
    path.parent().unwrap_or(path).to_owned()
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

    /// The system's programs and what they need.
    fn system(&mut self) {
        self.bind("--ro-bind", Path::new("/usr"), Path::new("/usr"));
        for part in ["/bin", "/lib", "/lib64", "/sbin"].map(Path::new) {
            match std::fs::read_link(part) {
                Ok(target) => self.bind("--symlink", &target, part),
                Err(_) => self.bind("--ro-bind-try", part, part),
            }
        }
        for part in NEEDED.map(Path::new) {
            self.bind("--ro-bind-try", part, part);
        }
    }

    /// Opens what a program needs that is not the system's. The Python of a
    /// project needs all of the project's environment.
    fn program(&mut self, program: &Program, places: &Places) -> Result<(), String> {
        let (real, named) = (folder_of(&program.real), folder_of(&program.named));
        let environment = folder_of(&named);
        if environment.join("pyvenv.cfg").is_file() {
            self.open_own(real.clone(), places)?;
            self.open_own(environment, places)?;
            return self.library(&real, &program.named, places);
        }
        self.linked(program, &real, &named, places)
    }

    /// Opens the folder `real` of a program, and puts the link there by which
    /// the person named it, when that is in another folder.
    fn linked(
        &mut self,
        program: &Program,
        real: &Path,
        named: &Path,
        places: &Places,
    ) -> Result<(), String> {
        let is_there = real == named || named.starts_with("/usr");
        if !is_there && named != places.home {
            // The home of the server stays, so a link in it would be in the
            // way of the next one.
            self.0.extend(["--tmpfs".into(), named.into()]);
        }
        self.open_own(real.to_owned(), places)?;
        if !is_there {
            self.bind("--symlink", &program.real, &program.named);
        }
        Ok(())
    }

    /// Opens what the Python in the folder `real` needs, which uv, pyenv or
    /// mise installed: its library beside that folder, and the linked
    /// folder by which `named` leads there.
    fn library(&mut self, real: &Path, named: &Path, places: &Places) -> Result<(), String> {
        let all = real.parent().filter(|_| real.ends_with("bin"));
        let Some(all) = all.filter(|p| !p.starts_with("/usr") && !opens_too_much(p, places)) else {
            return Ok(());
        };
        self.open_own(all.to_owned(), places)?;
        if let Some((link, target)) = linked_folder(named) {
            self.bind("--symlink", &target, &link);
        }
        Ok(())
    }

    /// Opens the folder `path` of a program for reading. Those of the system
    /// are open already.
    fn open_own(&mut self, path: PathBuf, places: &Places) -> Result<(), String> {
        if path.starts_with("/usr") {
            return Ok(());
        }
        self.open(&Folder { path, write: false }, places)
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

/// The first linked folder on the way from the link `named` to its program,
/// and where it leads.
fn linked_folder(named: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut at = named.to_owned();
    for _ in 0..MAX_LINKS {
        let target = std::fs::read_link(&at).ok()?;
        at = at.parent()?.join(target);
        let is_link = |p: &&Path| p.is_symlink();
        let above: Vec<&Path> = at.ancestors().skip(1).collect();
        if let Some(link) = above.into_iter().rev().find(is_link) {
            return Some((link.to_owned(), link.canonicalize().ok()?));
        }
    }
    None
}

/// The most links that lead from one to the next.
const MAX_LINKS: usize = 8;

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
