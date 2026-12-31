// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! How a tool server starts: locked in with bubblewrap, so that it sees
//! the system's programs, an empty home of its own and the folders that
//! the person named. Everything else of the person is not there.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::needs::{self, PATH, folder_of};
use crate::places::{Places, make};
use crate::profile::{Folder, Opened, Profile};

/// The program that locks in.
const BWRAP: &str = "/usr/bin/bwrap";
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

/// The way in which a server starts.
#[derive(Debug)]
struct Way {
    program: Program,
    /// The folder in which its own programs are found.
    programs: Option<PathBuf>,
    /// The folders that are opened, those within others last.
    opens: Vec<(Opened, bool)>,
}

/// All that the server of `profile` would find open.
///
/// # Errors
///
/// Its program or a folder is not there, or would open too much.
pub(crate) fn opens(profile: &Profile, places: &Places) -> Result<Vec<Opened>, String> {
    if !profile.locked {
        return Ok(Vec::new());
    }
    let way = way(profile, places)?;
    Ok(way.opens.into_iter().map(|(opened, _)| opened).collect())
}

/// The command that starts the server `name`.
///
/// # Errors
///
/// It cannot be locked in, its program is not there, or more would be open
/// for it than the person allowed.
pub(crate) fn command(name: &str, profile: &Profile, places: &Places) -> Result<Command, String> {
    if !profile.locked {
        let mut command = Command::new(program(profile)?.named);
        command.args(profile.command.iter().skip(1));
        return Ok(command);
    }
    let way = allowed(name, profile, places)?;
    if !Path::new(BWRAP).is_file() {
        return Err(format!(
            "{BWRAP} is missing, so the server cannot be locked in"
        ));
    }
    let own = places.data.join(name);
    make(&own)?;
    forget_link(&way.program, places, &own)?;
    let mut command = Command::new(BWRAP);
    command.args(walls(profile, places, &way, &own));
    command.arg("--").arg(&way.program.named);
    command.args(profile.command.iter().skip(1));
    surround(&mut command, profile, places, way.programs.as_deref());
    Ok(command)
}

/// Why the server `name` would not start now, if so.
pub(crate) fn refusal(name: &str, profile: &Profile, places: &Places) -> Option<String> {
    let start = if profile.locked {
        allowed(name, profile, places).map(drop)
    } else {
        program(profile).map(drop)
    };
    start.err()
}

/// The way in which the server `name` starts, when it opens no more than the
/// person allowed.
fn allowed(name: &str, profile: &Profile, places: &Places) -> Result<Way, String> {
    let way = way(profile, places)?;
    match way.opens.iter().find(|(o, _)| !profile.opens.contains(o)) {
        None => Ok(way),
        Some((new, _)) => Err(format!(
            "{name} would now open {}, which you have not allowed. It may have changed its own files. \
             Look at it again to allow it",
            new.real.display()
        )),
    }
}

fn program(profile: &Profile) -> Result<Program, String> {
    let wanted = profile.command.first().map_or("", String::as_str);
    find(wanted).ok_or_else(|| format!("{wanted}: there is no such program"))
}

/// Works out what the server of `profile` needs. Nothing is changed.
fn way(profile: &Profile, places: &Places) -> Result<Way, String> {
    let program = program(profile)?;
    let (parts, programs) = needs::of(&program.named, &program.real)?;
    let named = profile.folders.iter().map(named_by_the_person);
    let mut opens = named.collect::<Result<Vec<_>, _>>()?;
    for part in parts {
        let part = within(part, &opens);
        // What the person named goes before what a program needs.
        if !opens.iter().any(|(o, _)| o.path == part.path) {
            opens.push((part, false));
        }
    }
    if let Some((bad, _)) = opens.iter().find(|(o, _)| opens_too_much(&o.real, places)) {
        return Err(format!(
            "{}: a server may not see your whole home, the system's sockets or the guard's own files",
            bad.path.display()
        ));
    }
    // A folder of the program stays closed to changes in one that is not, and
    // the other way round.
    opens.sort_by_key(|(o, _)| o.path.components().count());
    Ok(Way {
        program,
        programs,
        opens,
    })
}

fn named_by_the_person(folder: &Folder) -> Result<(Opened, bool), String> {
    let real = folder.path.canonicalize();
    let real = real.map_err(|e| format!("{}: {e}", folder.path.display()))?;
    let path = folder.path.clone();
    Ok((Opened { path, real }, folder.write))
}

/// `part` by its real path, when its own path leads through a link in one of
/// the folders `opens`: that link is inside too.
fn within(part: Opened, opens: &[(Opened, bool)]) -> Opened {
    let is_linked = |(folder, _): &(Opened, bool)| {
        let rest = part.path.strip_prefix(&folder.path);
        rest.is_ok_and(|rest| folder.real.join(rest) != part.real)
    };
    let path = if opens.iter().any(is_linked) {
        part.real.clone()
    } else {
        part.path
    };
    Opened { path, ..part }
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
fn surround(command: &mut Command, profile: &Profile, places: &Places, programs: Option<&Path>) {
    let mut path = OsString::from(PATH.join(":"));
    if let Some(folder) = programs {
        path.push(":");
        path.push(folder);
    }
    command.env_clear().env("PATH", path);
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
    let path = std::env::var_os("PATH").unwrap_or_else(|| PATH.join(":").into());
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
fn walls(profile: &Profile, places: &Places, way: &Way, own: &Path) -> Vec<OsString> {
    let mut args = Args::default();
    args.flags("--unshare-all --unshare-user --disable-userns --die-with-parent --new-session");
    if profile.network {
        args.flags("--share-net");
    }
    args.system();
    args.flags("--proc /proc --dev /dev --tmpfs /tmp");
    args.bind("--bind", own, &places.home);
    args.open(way, places);
    args.0.push("--chdir".into());
    args.0.push(places.home.clone().into());
    args.0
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

    /// Opens the folders, and puts the link there by which the person named
    /// the program, when nothing else shows it.
    fn open(&mut self, way: &Way, places: &Places) {
        let Program { named, real } = &way.program;
        let folder = folder_of(named);
        let shows = |(o, _): &(Opened, bool)| folder.starts_with(&o.path);
        let is_there = folder.starts_with("/usr") || way.opens.iter().any(shows);
        if !is_there && folder != places.home {
            // The home of the server stays, so a link in it would be in the
            // way of the next one.
            self.0.extend(["--tmpfs".into(), folder.into()]);
        }
        for (opened, write) in &way.opens {
            let how = if *write { "--bind" } else { "--ro-bind" };
            self.bind(how, &opened.real, &opened.path);
        }
        if !is_there {
            self.bind("--symlink", real, named);
        }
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

#[cfg(test)]
#[path = "lock_opens_tests.rs"]
mod opens_tests;
