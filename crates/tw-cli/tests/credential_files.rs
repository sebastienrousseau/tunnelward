// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `[target.credential]` from the connector's file (ADR 0022): the
//! running connector sets the key it holds on what it sends the target,
//! in place of the agent's copy, and the agent never sees it; a stdio
//! target cannot take one.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

mod common;

use common::procs::{
    bound, connector_file, expect, gateway_file, spawn_connector, spawn_gateway_lines,
};
use common::{Res, Running, pki_dir, text};

/// A target that sends on each request's `Authorization` value and
/// answers 200 with an empty JSON object.
fn target() -> Res<(String, mpsc::Receiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        for mut tcp in listener.incoming().flatten() {
            let mut reader = BufReader::new(&mut tcp);
            let mut value = "-".to_owned();
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some((name, v)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("authorization")
                {
                    v.trim().clone_into(&mut value);
                }
                line.clear();
            }
            let _ok = tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
            let _sent = sent.send(value);
        }
    });
    Ok((addr, received))
}

/// An agent's GET carrying its own copy of the key; the whole answer.
fn ask(ingress: &str) -> Res<String> {
    let mut agent = TcpStream::connect(ingress)?;
    agent.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        agent,
        "GET /mcp/x HTTP/1.1\r\nhost: h\r\nauthorization: Bearer agents-copy\r\nconnection: close\r\n\r\n"
    )?;
    let mut answer = String::new();
    agent.read_to_string(&mut answer)?;
    Ok(answer)
}

/// A gateway on loopback ports in `dir`: the process, its connector
/// address and its ingress address.
fn gateway(dir: &Path) -> Res<(Running, String, String)> {
    let (gateway, out, _) = spawn_gateway_lines(&gateway_file(dir, "127.0.0.1:0", "127.0.0.1:0")?)?;
    let started = expect(&out, "connectors on")?;
    let (connectors, ingress) = (bound(&started, "connectors")?, bound(&started, "agents")?);
    Ok((gateway, connectors, ingress))
}

/// The connector's file in `dir`, holding the key `s3cret` for `target`.
fn holding_a_key(dir: &Path, connectors: &str, target: &str) -> Res<std::path::PathBuf> {
    let file = connector_file(dir, connectors, &format!("http://{target}"), "\"mcp\"")?;
    let credential = "\n[target.credential]\nfile = \"downstream.token\"\nprefix = \"Bearer \"\n";
    std::fs::write(&file, std::fs::read_to_string(&file)? + credential)?;
    std::fs::write(dir.join("downstream.token"), "s3cret\n")?;
    Ok(file)
}

/// A gateway and a connector in `dir` holding the key for `target`:
/// both processes and the ingress, once registered.
fn tunnel(dir: &Path, target: &str) -> Res<(Running, Running, String)> {
    let (gateway, connectors, ingress) = gateway(dir)?;
    let (connector, out) = spawn_connector(&holding_a_key(dir, &connectors, target)?)?;
    expect(&out, "Registered")?;
    Ok((gateway, connector, ingress))
}

#[test]
fn the_connector_sets_the_key_it_holds_and_the_agent_never_sees_it() -> Res<()> {
    let dir = pki_dir("credential")?;
    let (target, seen) = target()?;
    let (_gateway, _connector, ingress) = tunnel(&dir, &target)?;
    let answer = ask(&ingress)?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(
        !answer.contains("s3cret"),
        "the agent saw the key: {answer}"
    );
    assert_eq!(seen.recv_timeout(Duration::from_secs(10))?, "Bearer s3cret");
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn a_stdio_target_takes_no_credential() -> Res<()> {
    let dir = pki_dir("credential-stdio")?;
    let file = connector_file(&dir, "127.0.0.1:1", "unused", "\"mcp\"")?;
    let text_now = std::fs::read_to_string(&file)?.replace("url = \"unused\"", "stdio = [\"x\"]");
    std::fs::write(&file, text_now + "\n[target.credential]\nfile = \"t\"\n")?;
    let out = Command::new(env!("CARGO_BIN_EXE_tunnelward"))
        .args(["connector", "--config", &file.to_string_lossy()])
        .output()?;
    assert!(!out.status.success());
    let errors = text(&out.stderr);
    assert!(
        errors.contains("[target.credential]: HTTP targets only"),
        "{errors}"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}
