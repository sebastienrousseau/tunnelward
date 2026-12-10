// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The answer token vectors (ADR 0023, `tests/vectors/answer-v1.txt`):
//! [`answer::check`] reaches every verdict they name, and so must each
//! SDK verifier. The SDKs need their runtimes (Node 24.7 or later, JDK
//! 25 or later, .NET 10 with ML-DSA), so their tests are ignored by
//! default; `scripts/sdk-interop.sh` runs them.
//!
//! Each SDK verifier runs as `<program> answer`, reads one case per line,
//! `<key> <token> <request> <answer>` with the key and bodies in
//! base64url, and prints `ok <payload JSON>` or `error <kind>`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use tunnelward_mcp::answer::{self, AnswerError};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// One case of the file, its fields by name, the file's key filled in
/// where the case names none.
type Case = HashMap<String, String>;

/// The cases of `tests/vectors/answer-v1.txt`.
fn cases() -> Res<Vec<Case>> {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/answer-v1.txt"),
    )?;
    let (public, mut cases) = parse(&text)?;
    for case in &mut cases {
        case.entry("public".into())
            .or_insert_with(|| public.clone());
    }
    Ok(cases)
}

/// The file's key and its cases, as `text` writes them.
fn parse(text: &str) -> Res<(String, Vec<Case>)> {
    let mut public = String::new();
    let mut cases: Vec<Case> = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (name, value) = line.split_once(" = ").ok_or("not name = value")?;
        match name {
            "public" if cases.is_empty() => value.clone_into(&mut public),
            "case" => cases.push(HashMap::from([("case".into(), value.into())])),
            _ => add(cases.last_mut(), name, value)?,
        }
    }
    Ok((public, cases))
}

/// `name = value` added to `case`, the one being read.
fn add(case: Option<&mut Case>, name: &str, value: &str) -> Res<()> {
    let case = case.ok_or("a field before any case")?;
    if case.insert(name.into(), value.into()).is_some() {
        return Err(format!("{name} twice in a case").into());
    }
    Ok(())
}

fn unhex(text: &str) -> Res<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|i| {
            Ok(u8::from_str_radix(
                text.get(i..i + 2).ok_or("odd hex")?,
                16,
            )?)
        })
        .collect()
}

/// `field` of `case`.
fn field<'c>(case: &'c Case, field: &str) -> Res<&'c str> {
    Ok(case.get(field).ok_or_else(|| format!("{field} missing"))?)
}

/// The verdict [`answer::check`] reaches on `case`.
fn rust_verdict(case: &Case) -> Res<String> {
    let checked = answer::check(
        &unhex(field(case, "public")?)?,
        field(case, "token")?,
        &unhex(field(case, "request")?)?,
        &unhex(field(case, "answer")?)?,
    );
    Ok(match checked {
        Ok(said) => {
            let id = said.request_id.as_deref().unwrap_or("-");
            assert_eq!(id, field(case, "request_id")?, "{}", field(case, "case")?);
            assert_eq!(said.status.to_string(), field(case, "status")?);
            "ok".into()
        }
        Err(e) => kind(&e).into(),
    })
}

fn kind(e: &AnswerError) -> &'static str {
    match e {
        AnswerError::Malformed => "malformed",
        AnswerError::Signature => "signature",
        AnswerError::Payload => "payload",
        AnswerError::Key => "key",
        AnswerError::Request => "request",
        AnswerError::Answer => "answer",
        _ => "unknown",
    }
}

#[test]
fn the_rust_verifier_reaches_every_verdict() -> Res<()> {
    let cases = cases()?;
    assert!(cases.len() >= 32, "{} cases", cases.len());
    for case in &cases {
        let name = field(case, "case")?;
        assert_eq!(rust_verdict(case)?, field(case, "expect")?, "{name}");
    }
    Ok(())
}

/// Unpadded base64url.
fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n =
            (chunk.iter().enumerate()).fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// The line a verifier reads for `case`.
fn input(case: &Case) -> Res<String> {
    Ok(format!(
        "{} {} {} {}",
        b64url(&unhex(field(case, "public")?)?),
        field(case, "token")?,
        b64url(&unhex(field(case, "request")?)?),
        b64url(&unhex(field(case, "answer")?)?),
    ))
}

/// Checks the line a verifier printed for `case`.
fn assert_line(case: &Case, line: &str) -> Res<()> {
    let name = field(case, "case")?;
    let (got, rest) = line.trim_end().split_once(' ').ok_or("no verdict")?;
    let expect = field(case, "expect")?;
    if expect != "ok" {
        assert_eq!((got, rest), ("error", expect), "{name}");
        return Ok(());
    }
    assert_eq!(got, "ok", "{name}: {line}");
    let payload: Value = serde_json::from_str(rest)?;
    let id = payload["request_id"].as_str().unwrap_or("-");
    assert_eq!(id, field(case, "request_id")?, "{name}");
    assert_eq!(
        payload["status"].to_string(),
        field(case, "status")?,
        "{name}"
    );
    Ok(())
}

/// Runs `command` as a verifier over every case.
fn check(mut command: Command) -> Res<()> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    for case in cases()? {
        writeln!(stdin, "{}", input(&case)?)?;
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        assert_line(&case, &line)?;
    }
    drop(stdin);
    assert!(child.wait()?.success());
    Ok(())
}

#[test]
#[ignore = "needs Node 24.7 or later: scripts/sdk-interop.sh"]
fn the_typescript_verifier_on_node() -> Res<()> {
    let mut node = Command::new(std::env::var("NODE").unwrap_or_else(|_| "node".into()));
    node.arg(repo().join("sdk/typescript/receipt/interop.ts"))
        .arg("answer");
    check(node)
}

#[test]
#[ignore = "needs JDK 25 or later: scripts/sdk-interop.sh"]
fn the_java_verifier() -> Res<()> {
    let dir = repo()
        .join("sdk/java/receipt/src/main/java/io/github/sebastienrousseau/tunnelward/receipt");
    let mut java = Command::new(std::env::var("JAVA").unwrap_or_else(|_| "java".into()));
    java.arg(dir.join("Interop.java")).arg("answer");
    check(java)
}

#[test]
#[ignore = "needs .NET 10 with ML-DSA (Windows, or Linux with OpenSSL 3.5): scripts/sdk-interop.sh"]
fn the_dotnet_verifier() -> Res<()> {
    let mut dotnet = Command::new(std::env::var("DOTNET").unwrap_or_else(|_| "dotnet".into()));
    dotnet
        .args(["run", "-c", "Release", "--project"])
        .arg(repo().join("sdk/dotnet/Interop"))
        .args(["--", "answer"]);
    check(dotnet)
}
