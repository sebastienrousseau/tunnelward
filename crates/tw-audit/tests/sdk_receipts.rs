// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

//! The SDK receipt verifiers against receipts this crate issues (ADR
//! 0008): each SDK must accept a receipt the gateway signed and refuse
//! one changed byte, another key, a lying key id, an unknown version and
//! garbage, with the same verdict as [`receipt::verify`], and refuse
//! every receipt under a key they cannot read as not signed by it. They need their
//! runtimes (Node 24.7 or later, JDK 25 or later, .NET 10 with ML-DSA),
//! so they are ignored by default; `scripts/sdk-interop.sh` runs them.
//!
//! Each verifier runs as `<program> <public key, base64url>`, reads one
//! receipt per line and prints `ok <payload JSON>` or `error <kind>`,
//! the kind being `malformed`, `signature`, `payload` or `key`.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use tunnelward_audit::receipt::{self, Receipt};
use tunnelward_audit::{Call, b64, digest, key_id};
use tunnelward_crypto::composite::SigningKey;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// The receipt label of format version 1, as every verifier knows it.
const LABEL: &[u8] = b"tunnelward receipt v1\0";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sample() -> Receipt {
    let mut r = Receipt::default();
    r.request_id = "01JC0000000000000000000000".into();
    r.method = "POST".into();
    r.path = "/mcp".into();
    r.evidence = "cryptographic".into();
    r.calls = vec![Call {
        method: "tools/call".into(),
        tool: Some("pay".into()),
        arguments: Some(digest(b"{}")),
    }];
    r.decision = "forwarded".into();
    r.status = 200;
    r
}

/// `payload` signed as a receipt by `key`, bypassing [`receipt::issue`],
/// which only writes well-formed version 1 payloads.
fn signed(key: &SigningKey, payload: &[u8]) -> Res<String> {
    let signature = key.sign(&[LABEL, payload].concat())?;
    Ok(format!(
        "{}.{}",
        b64::encode(payload),
        b64::encode(&signature)
    ))
}

/// A case: its name, the receipt text and the verdict expected.
type Case = (&'static str, String, &'static str);

/// `good`, a receipt by `key`, tampered with in each way that must break
/// its signature: a changed payload byte, a cut signature, and each half
/// of the composite signature taken from `other`'s over the same payload.
fn tampered(good: &str, other: &SigningKey) -> Res<Vec<Case>> {
    let (payload, signature) = good.split_once('.').ok_or("no dot")?;
    let json = b64::decode(payload).ok_or("payload")?;
    let changed = String::from_utf8(json.clone())?.replacen("200", "201", 1);
    let ours = b64::decode(signature).ok_or("signature")?;
    let theirs = other.sign(&[LABEL, &json].concat())?;
    let swap = |ed: &[u8], ml: &[u8]| format!("{payload}.{}", b64::encode(&[ed, ml].concat()));
    Ok(vec![
        (
            "one changed byte",
            format!("{}.{signature}", b64::encode(changed.as_bytes())),
            "signature",
        ),
        (
            "a cut signature",
            format!("{payload}.{}", &signature[..signature.len() - 8]),
            "signature",
        ),
        (
            "a forged ML-DSA half",
            swap(&ours[..64], &theirs[64..]),
            "signature",
        ),
        (
            "a forged Ed25519 half",
            swap(&theirs[..64], &ours[64..]),
            "signature",
        ),
        (
            "an Ed25519 half with S out of range",
            swap(&[&ours[..32], &[0xff; 32][..]].concat(), &ours[64..]),
            "signature",
        ),
    ])
}

/// `good` with its version changed to 2, signed again by `key`.
fn version_2(key: &SigningKey, good: &str) -> Res<String> {
    let payload = good.split_once('.').ok_or("no dot")?.0;
    let json = String::from_utf8(b64::decode(payload).ok_or("payload")?)?;
    signed(key, json.replacen("\"v\":1", "\"v\":2", 1).as_bytes())
}

/// The receipts every verifier is given.
fn cases(key: &SigningKey) -> Res<Vec<Case>> {
    let id = key_id(&key.public_key());
    let good = receipt::issue(key, &id, &sample())?;
    let (other, _) = SigningKey::generate()?;
    let mut cases = vec![("a good receipt", good.clone(), "ok")];
    cases.extend(tampered(&good, &other)?);
    cases.extend([
        (
            "another key",
            receipt::issue(&other, &id, &sample())?,
            "signature",
        ),
        (
            "a lying key id",
            receipt::issue(key, "0000000000000000", &sample())?,
            "key",
        ),
        ("version 2", version_2(key, &good)?, "payload"),
        ("not JSON", signed(key, b"not json")?, "payload"),
        ("a JSON array", signed(key, b"[1]")?, "payload"),
        ("no dot", "x".into(), "malformed"),
        ("not base64url", "!.!".into(), "malformed"),
        (
            "base64url of 4n+1 characters",
            "AAAAA.AAAA".into(),
            "malformed",
        ),
    ]);
    Ok(cases)
}

/// The verdict [`receipt::verify`] reaches on `text`.
fn rust_verdict(public: &[u8], text: &str) -> &'static str {
    match receipt::verify(public, text) {
        Ok(_) => "ok",
        Err(receipt::Error::Malformed) => "malformed",
        Err(receipt::Error::Signature) => "signature",
        Err(receipt::Error::Payload) => "payload",
        Err(receipt::Error::Key) => "key",
        Err(_) => "unknown",
    }
}

/// Checks one line a verifier printed for case `name`.
fn assert_line(name: &str, verdict: &str, line: &str, key: &str) -> Res<()> {
    let (got, rest) = line.trim_end().split_once(' ').ok_or("no verdict")?;
    if verdict != "ok" {
        assert_eq!((got, rest), ("error", verdict), "{name}");
        return Ok(());
    }
    assert_eq!(got, "ok", "{name}: {line}");
    let fields: Value = serde_json::from_str(rest)?;
    assert_eq!(fields["request_id"], "01JC0000000000000000000000");
    assert_eq!(fields["calls"][0]["tool"], "pay");
    assert_eq!(fields["key"], key);
    Ok(())
}

/// Runs `command` as a verifier with `public` over `cases`.
fn run(mut command: Command, public: &[u8], cases: &[Case]) -> Res<()> {
    let mut child = command
        .arg(b64::encode(public))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    for (name, text, verdict) in cases {
        writeln!(stdin, "{text}")?;
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        assert_line(name, verdict, &line, &key_id(public))?;
    }
    drop(stdin);
    assert!(child.wait()?.success());
    Ok(())
}

/// Checks that the Rust verifier reaches each expected verdict, then
/// runs a verifier from `command` over the same cases. Then again under
/// the key with its Ed25519 half unreadable (every byte 0xff, a y out
/// of range): every receipt that is not malformed is refused as not
/// signed by it, never an error of another kind.
fn check(command: impl Fn() -> Command) -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let public = key.public_key();
    let cases = cases(&key)?;
    for (name, text, verdict) in &cases {
        assert_eq!(rust_verdict(&public, text), *verdict, "Rust on {name}");
    }
    run(command(), &public, &cases)?;
    let unreadable = [&[0xff; 32][..], &public[32..]].concat();
    let refused: Vec<Case> = (cases.into_iter())
        .map(|(name, text, verdict)| {
            (
                name,
                text,
                if verdict == "malformed" {
                    verdict
                } else {
                    "signature"
                },
            )
        })
        .collect();
    for (name, text, verdict) in &refused {
        assert_eq!(
            rust_verdict(&unreadable, text),
            *verdict,
            "Rust, unreadable key, on {name}"
        );
    }
    run(command(), &unreadable, &refused)
}

#[test]
#[ignore = "needs Node 24.7 or later: scripts/sdk-interop.sh"]
fn the_typescript_verifier_on_node() -> Res<()> {
    check(|| {
        let mut node = Command::new(std::env::var("NODE").unwrap_or_else(|_| "node".into()));
        node.arg(repo().join("sdk/typescript/receipt/interop.ts"));
        node
    })
}

#[test]
#[ignore = "needs JDK 25 or later: scripts/sdk-interop.sh"]
fn the_java_verifier() -> Res<()> {
    let dir = repo()
        .join("sdk/java/receipt/src/main/java/io/github/sebastienrousseau/tunnelward/receipt");
    check(|| {
        let mut java = Command::new(std::env::var("JAVA").unwrap_or_else(|_| "java".into()));
        java.arg(dir.join("Interop.java"));
        java
    })
}

#[test]
#[ignore = "needs .NET 10 with ML-DSA (Windows, or Linux with OpenSSL 3.5): scripts/sdk-interop.sh"]
fn the_dotnet_verifier() -> Res<()> {
    check(|| {
        let mut dotnet = Command::new(std::env::var("DOTNET").unwrap_or_else(|_| "dotnet".into()));
        dotnet
            .args(["run", "-c", "Release", "--project"])
            .arg(repo().join("sdk/dotnet/Interop"))
            .args(["--", "receipt"]);
        dotnet
    })
}
