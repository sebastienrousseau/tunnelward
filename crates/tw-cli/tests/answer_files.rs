// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `[answers]` from the connector's file (ADR 0023): the running
//! connector signs its answer to a `tools/call`, the token reaches the
//! agent through the gateway, and `tunnelward answer verify` passes on
//! the bodies the agent sent and got, and fails once the answer changed.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

mod common;

use common::procs::{
    bound, connector_file, expect, gateway_file, spawn_connector, spawn_gateway_lines,
};
use common::{Res, Running, pki_dir, text, tunnelward};

const CALL: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"balance"}}"#;
const ANSWER: &str = r#"{"jsonrpc":"2.0","id":7,"result":{"content":[]}}"#;

/// A target answering every request with [`ANSWER`].
fn target() -> Res<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    std::thread::spawn(move || {
        for mut tcp in listener.incoming().flatten() {
            let mut reader = BufReader::new(&mut tcp);
            let mut length = 0;
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some((name, v)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = v.trim().parse().unwrap_or(0);
                }
                line.clear();
            }
            let mut body = vec![0; length];
            let _read = reader.read_exact(&mut body);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                ANSWER.len()
            );
            let _ok = tcp.write_all((head + ANSWER).as_bytes());
        }
    });
    Ok(addr)
}

/// The agent's POST of [`CALL`]: the answer's head and body.
fn call(ingress: &str) -> Res<(String, String)> {
    let mut agent = TcpStream::connect(ingress)?;
    agent.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        agent,
        "POST /mcp/x HTTP/1.1\r\nhost: h\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{CALL}",
        CALL.len()
    )?;
    let mut answer = String::new();
    agent.read_to_string(&mut answer)?;
    let (head, body) = answer.split_once("\r\n\r\n").ok_or("no head")?;
    Ok((head.to_owned(), body.to_owned()))
}

/// The value of header `name` in `head`.
fn header<'h>(head: &'h str, name: &str) -> Option<&'h str> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// A gateway on loopback ports in `dir`: the process, its connector
/// address and its ingress address.
fn gateway(dir: &Path) -> Res<(Running, String, String)> {
    let (gateway, out, _) = spawn_gateway_lines(&gateway_file(dir, "127.0.0.1:0", "127.0.0.1:0")?)?;
    let started = expect(&out, "connectors on")?;
    let (connectors, ingress) = (bound(&started, "connectors")?, bound(&started, "agents")?);
    Ok((gateway, connectors, ingress))
}

/// A gateway and a connector in `dir` signing its answers from `target`.
fn tunnel(dir: &Path, target: &str) -> Res<(Running, Running, String)> {
    let (gateway, connectors, ingress) = gateway(dir)?;
    let file = connector_file(dir, &connectors, &format!("http://{target}"), "\"mcp\"")?;
    let signing = "\n[answers]\nkey = \"answers.key\"\n";
    std::fs::write(&file, std::fs::read_to_string(&file)? + signing)?;
    let (connector, out) = spawn_connector(&file)?;
    expect(&out, "Registered")?;
    Ok((gateway, connector, ingress))
}

/// A new answer key in `dir`, then [`CALL`] through a tunnel signing
/// with it: the agent's `tw-answer` and the body it got.
fn signed_call(dir: &Path) -> Res<(String, String)> {
    let key = dir.join("answers.key");
    let made = tunnelward(&["answer", "keygen", "--out", &key.to_string_lossy()])?;
    assert!(made.status.success(), "{}", text(&made.stderr));
    let (_gateway, _connector, ingress) = tunnel(dir, &target()?)?;
    let (head, body) = call(&ingress)?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let token = header(&head, "tw-answer").ok_or("no tw-answer")?;
    Ok((token.to_owned(), body))
}

/// `tunnelward answer verify` on `token`, with the key and the bodies
/// in `dir`.
fn verify(dir: &Path, token: &str) -> Res<std::process::Output> {
    let public = dir.join("answers.key.pub");
    let (request, answer) = (dir.join("request.json"), dir.join("answer.json"));
    Ok(tunnelward(&[
        "answer",
        "verify",
        "--key",
        &public.to_string_lossy(),
        "--request",
        &request.to_string_lossy(),
        "--answer",
        &answer.to_string_lossy(),
        token,
    ])?)
}

#[test]
fn the_agent_checks_the_connector_s_signature_on_its_answer() -> Res<()> {
    let dir = pki_dir("answers")?;
    let (token, body) = signed_call(&dir)?;
    assert_eq!(body, ANSWER);
    std::fs::write(dir.join("request.json"), CALL)?;
    std::fs::write(dir.join("answer.json"), &body)?;
    let checked = verify(&dir, &token)?;
    assert!(checked.status.success(), "{}", text(&checked.stderr));
    assert!(text(&checked.stdout).contains("\"status\": 200"));
    std::fs::write(dir.join("answer.json"), body.replace("[]", "[1]"))?;
    let refused = text(&verify(&dir, &token)?.stderr);
    assert!(
        refused.contains("the answer is not the one the connector sent"),
        "{refused}"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn a_connector_without_its_answer_key_does_not_start() -> Res<()> {
    let dir = pki_dir("answers-missing")?;
    let file = connector_file(&dir, "127.0.0.1:1", "http://127.0.0.1:1", "\"mcp\"")?;
    std::fs::write(
        &file,
        std::fs::read_to_string(&file)? + "\n[answers]\nkey = \"none.key\"\n",
    )?;
    let out = tunnelward(&["connector", "--config", &file.to_string_lossy()])?;
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("[answers] key:"),
        "{}",
        text(&out.stderr)
    );
    Ok(std::fs::remove_dir_all(dir)?)
}
