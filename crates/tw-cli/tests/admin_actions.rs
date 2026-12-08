// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `POST /policy/reload` and `POST /keys/rotate` on a running
//! `tunnelward gateway`: the binary takes them from its admin API.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

use common::procs::{expect, spawn_gateway_lines};
use common::{Res, pki_dir, text, tunnelward};

/// A gateway file with an admin API on `admin` and an audit log signed
/// by `key`, checkpointed after every line.
fn write(dir: &Path, admin: &str, key: &str) -> Res<std::path::PathBuf> {
    let path = dir.join("tunnelward.toml");
    std::fs::write(
        &path,
        format!(
            "[listen]\nconnectors = \"127.0.0.1:0\"\ningress = \"127.0.0.1:0\"\nadmin = \"{admin}\"\n\n\
             [tls]\ncert = \"gateway.crt\"\nkey = \"gateway.key\"\nclient_ca = \"ca.crt\"\n\n\
             [audit]\npath = \"audit.jsonl\"\nkey = \"{key}\"\npseudonym_key = \"a.key.pseudonym\"\n\
             checkpoint_every = 1\n"
        ),
    )?;
    Ok(path)
}

/// `POST path` to the admin API at `admin`: the status line and body.
fn post(admin: &str, path: &str) -> Res<(String, String)> {
    let mut tcp = TcpStream::connect(admin)?;
    write!(
        tcp,
        "POST {path} HTTP/1.1\r\nhost: admin\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    )?;
    let mut answer = String::new();
    tcp.read_to_string(&mut answer)?;
    let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
    Ok((
        head.lines().next().unwrap_or_default().to_owned(),
        body.to_owned(),
    ))
}

/// Waits up to ten seconds for the file at `path` to satisfy `done`.
fn written(path: &Path, done: impl Fn(&str) -> bool) -> Res<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if std::fs::read_to_string(path).is_ok_and(|log| done(&log)) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(format!("{} never got there", path.display()).into())
}

fn keygen(dir: &Path, name: &str) -> Res<()> {
    let out = tunnelward(&[
        "audit",
        "keygen",
        "--out",
        &dir.join(name).to_string_lossy(),
    ])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    Ok(())
}

/// Fails unless `POST path` answers a status line with `code` and a body
/// with `text`.
fn answers(admin: &str, path: &str, code: &str, text: &str) -> Res<()> {
    let (status, body) = post(admin, path)?;
    assert!(status.contains(code), "{path}: {status} {body}");
    assert!(body.contains(text), "{path}: {body}");
    Ok(())
}

/// Rotation refused while the file names the key in use, then done.
fn rotate(dir: &Path, admin: &str, out: &common::procs::Lines) -> Res<()> {
    answers(admin, "/keys/rotate", "409", "holds the key in use")?;
    write(dir, admin, "b.key")?;
    answers(admin, "/keys/rotate", "200", "key:")?;
    expect(out, "audit key rotated to")?;
    Ok(())
}

/// A reload that passes, then one of a broken file; waits until both are
/// logged and signed, since the writer thread logs after answering.
fn reload(config: &Path, admin: &str, log: &Path) -> Res<()> {
    answers(admin, "/policy/reload", "200", "reloaded")?;
    std::fs::write(config, "not toml [")?;
    answers(admin, "/policy/reload", "409", "error")?;
    written(log, |text| {
        let last = text.lines().last().unwrap_or_default();
        text.matches("\"action\":\"reload\"").count() == 2 && last.contains("\"checkpoint\"")
    })
}

/// `audit verify` passes with both public keys and fails with the old one.
fn verify_both(dir: &Path, log: &Path) -> Res<()> {
    let log = log.to_string_lossy().into_owned();
    let a = dir.join("a.key.pub").to_string_lossy().into_owned();
    let b = dir.join("b.key.pub").to_string_lossy().into_owned();
    let both = tunnelward(&["audit", "verify", "--key", &format!("{a},{b}"), &log])?;
    assert!(
        both.status.success(),
        "{}{}",
        text(&both.stdout),
        text(&both.stderr)
    );
    let old = tunnelward(&["audit", "verify", "--key", &a, &log])?;
    assert!(
        !old.status.success(),
        "the new key signs after the rotation"
    );
    Ok(())
}

/// Two audit keys in a fresh directory, and a gateway signing with the
/// first: the directory, the admin address, the file, the gateway and
/// its stdout lines.
type Rig = (
    std::path::PathBuf,
    String,
    std::path::PathBuf,
    common::Running,
    common::procs::Lines,
);

fn rig() -> Res<Rig> {
    let dir = pki_dir("admin-actions")?;
    keygen(&dir, "a.key")?;
    keygen(&dir, "b.key")?;
    let admin = TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string();
    let config = write(&dir, &admin, "a.key")?;
    let (gateway, out, _err) = spawn_gateway_lines(&config)?;
    expect(&out, "tunnelward gateway:")?;
    Ok((dir, admin, config, gateway, out))
}

#[test]
fn the_gateway_reloads_and_rotates_its_audit_key_when_asked() -> Res<()> {
    let (dir, admin, config, gateway, out) = rig()?;
    let log = dir.join("audit.jsonl");
    rotate(&dir, &admin, &out)?;
    reload(&config, &admin, &log)?;
    drop(gateway);
    verify_both(&dir, &log)?;
    let entries = std::fs::read_to_string(&log)?;
    assert_eq!(entries.matches("\"action\":\"rotate-keys\"").count(), 2);
    Ok(std::fs::remove_dir_all(dir)?)
}
