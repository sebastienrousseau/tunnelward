// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Writes the answer token vectors of ADR 0023 to standard output:
//!
//! ```text
//! cargo run -q -p tunnelward-mcp --example answer_vectors \
//!   > crates/tw-mcp/tests/vectors/answer-v1.txt
//! ```
//!
//! Keys are new and ML-DSA signing is randomised, so each run writes
//! other bytes with the same verdicts: rerun only when the cases change.

use std::fmt::Write as _;

use serde_json::{Value, json};
use tunnelward_crypto::composite::SigningKey;
use tunnelward_mcp::answer::{self, Answer};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const LABEL: &[u8] = b"tunnelward answer v1\0";
const REQUEST: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"balance","arguments":{"account":"Zürich-1"}}}"#;
const ANSWER: &str =
    r#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"42"}]}}"#;
const REQUEST_ID: &str = "01JC0000000000000000000000";
const ISSUED: u64 = 1_765_000_000_000;

/// One case: a name, the key, the bodies, the token, the verdict.
struct Case {
    name: &'static str,
    public: Vec<u8>,
    request: Vec<u8>,
    answer: Vec<u8>,
    token: String,
    expect: &'static str,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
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

/// `payload` signed under `label` by `key`, as a token.
fn raw(key: &SigningKey, label: &[u8], payload: &[u8]) -> Res<String> {
    let signature = key.sign(&[label, payload].concat())?;
    Ok(format!("{}.{}", b64url(payload), b64url(&signature)))
}

/// The payload a good token by `key` carries, changed by `change`.
fn payload(key: &SigningKey, change: impl Fn(&mut Value)) -> Res<Vec<u8>> {
    let mut payload = json!({
        "v": 1,
        "issued": ISSUED,
        "key": answer::key_id(&key.public_key()),
        "request_id": REQUEST_ID,
        "request_digest": answer::digest(REQUEST.as_bytes()),
        "answer_digest": answer::digest(ANSWER.as_bytes()),
        "status": 200,
    });
    change(&mut payload);
    Ok(serde_json::to_vec(&payload)?)
}

/// What `key` signs through [`answer::sign`] for the two bodies.
fn signed(key: &SigningKey, request_id: Option<&str>, status: u16) -> Res<String> {
    let id = request_id.map(Into::into);
    let mut said = Answer::new(id, REQUEST.as_bytes(), ANSWER.as_bytes(), status);
    said.issued = ISSUED;
    Ok(answer::sign(key, &said)?)
}

/// Tokens a verifier must accept.
fn accepted(key: &SigningKey) -> Res<Vec<(&'static str, String, &'static str)>> {
    let with = |change: fn(&mut Value)| raw(key, LABEL, &payload(key, change)?);
    Ok(vec![
        ("a good answer", signed(key, Some(REQUEST_ID), 200)?, "ok"),
        ("no request id, a 502", signed(key, None, 502)?, "ok"),
        (
            "a null request id",
            with(|p| p["request_id"] = Value::Null)?,
            "ok",
        ),
        (
            "an unknown field",
            with(|p| p["later"] = json!(true))?,
            "ok",
        ),
    ])
}

/// Tokens whose payload a verifier must refuse, though signed.
fn payloads(key: &SigningKey) -> Res<Vec<(&'static str, String, &'static str)>> {
    let with = |change: fn(&mut Value)| raw(key, LABEL, &payload(key, change)?);
    Ok(vec![
        (
            "a lying key id",
            with(|p| p["key"] = json!("0000000000000000"))?,
            "key",
        ),
        ("version 2", with(|p| p["v"] = json!(2))?, "payload"),
        (
            "a key as a number",
            with(|p| p["key"] = json!(7))?,
            "payload",
        ),
        (
            "a request digest as a number",
            with(|p| p["request_digest"] = json!(7))?,
            "payload",
        ),
        ("no status", with(|p| p["status"] = Value::Null)?, "payload"),
        (
            "a status as a string",
            with(|p| p["status"] = json!("200"))?,
            "payload",
        ),
        (
            "a status out of range",
            with(|p| p["status"] = json!(70_000))?,
            "payload",
        ),
        (
            "a negative issue time",
            with(|p| p["issued"] = json!(-1))?,
            "payload",
        ),
        (
            "no answer digest",
            with(|p| drop(p.as_object_mut().map(|o| o.remove("answer_digest"))))?,
            "payload",
        ),
        (
            "a request id as a number",
            with(|p| p["request_id"] = json!(7))?,
            "payload",
        ),
        ("not JSON", raw(key, LABEL, b"not json")?, "payload"),
        ("a JSON array", raw(key, LABEL, b"[1]")?, "payload"),
        (
            "a good payload in an array",
            raw(
                key,
                LABEL,
                &[b"[", &payload(key, |_| {})?[..], b"]"].concat(),
            )?,
            "payload",
        ),
    ])
}

/// Tokens whose signature a verifier must refuse.
fn signatures(
    key: &SigningKey,
    other: &SigningKey,
) -> Res<Vec<(&'static str, String, &'static str)>> {
    let body = payload(key, |_| {})?;
    let mine = key.sign(&[LABEL, &body].concat())?;
    let theirs = other.sign(&[LABEL, &body].concat())?;
    let halves = |ed: &[u8], ml: &[u8]| format!("{}.{}", b64url(&body), b64url(&[ed, ml].concat()));
    let bumped = String::from_utf8(body.clone())?.replacen("200", "201", 1);
    let cut = b64url(&mine[..mine.len() - 6]);
    Ok(vec![
        (
            "one changed payload byte",
            format!("{}.{}", b64url(bumped.as_bytes()), b64url(&mine)),
            "signature",
        ),
        (
            "a cut signature",
            format!("{}.{cut}", b64url(&body)),
            "signature",
        ),
        (
            "a forged ML-DSA half",
            halves(&mine[..64], &theirs[64..]),
            "signature",
        ),
        (
            "a forged Ed25519 half",
            halves(&theirs[..64], &mine[64..]),
            "signature",
        ),
        (
            "an Ed25519 half with S out of range",
            halves(&[&mine[..32], &[0xff; 32][..]].concat(), &mine[64..]),
            "signature",
        ),
        (
            "signed under the receipt label",
            raw(key, b"tunnelward receipt v1\0", &body)?,
            "signature",
        ),
        (
            "another key",
            signed(other, Some(REQUEST_ID), 200)?,
            "signature",
        ),
    ])
}

/// Text that is not a token at all.
fn malformed() -> Vec<(&'static str, String, &'static str)> {
    vec![
        ("no dot", "x".into(), "malformed"),
        ("not base64url", "!.!".into(), "malformed"),
        ("a signature not base64url", "AAAA.!".into(), "malformed"),
        (
            "base64url of 4n+1 characters",
            "AAAAA.AAAA".into(),
            "malformed",
        ),
        (
            "over 16 KiB",
            format!("{}.AAAA", "A".repeat(16 * 1024)),
            "malformed",
        ),
    ]
}

/// Every case, under `key` unless a case says otherwise.
fn cases(key: &SigningKey, other: &SigningKey) -> Res<Vec<Case>> {
    let public = key.public_key();
    let (request, answer) = (REQUEST.as_bytes().to_vec(), ANSWER.as_bytes().to_vec());
    let case = |(name, token, expect): (&'static str, String, &'static str)| Case {
        name,
        public: public.clone(),
        request: request.clone(),
        answer: answer.clone(),
        token,
        expect,
    };
    let mut all: Vec<Case> = accepted(key)?.into_iter().map(case).collect();
    let good = all[0].token.clone();
    all.push(Case {
        answer: ANSWER.replace("42", "43").into_bytes(),
        expect: "answer",
        ..case(("one changed answer byte", good.clone(), ""))
    });
    all.push(Case {
        request: REQUEST.replace("balance", "balancf").into_bytes(),
        expect: "request",
        ..case(("one changed request byte", good.clone(), ""))
    });
    all.push(Case {
        public: [&[0xff; 32][..], &public[32..]].concat(),
        ..case(("a key whose Ed25519 half is unreadable", good, "signature"))
    });
    all.extend(signatures(key, other)?.into_iter().map(case));
    all.extend(payloads(key)?.into_iter().map(case));
    all.extend(malformed().into_iter().map(case));
    Ok(all)
}

const HEADER: &str = "\
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Answer token vectors, format version 1 (ADR 0023), written by
# crates/tw-mcp/examples/answer_vectors.rs. Each case names the
# connector's composite public key (Ed25519 then ML-DSA-65) when it is
# not the one at the top, the request and answer bodies (all hex), the
# token, and the verdict every verifier must reach: ok, or the first of
# malformed, signature, payload, key, request and answer that applies,
# in that order. An ok case also names the payload's request_id (or -)
# and status.
";

fn main() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let (other, _) = SigningKey::generate()?;
    let mut out = format!("{HEADER}\npublic = {}\n", hex(&key.public_key()));
    for c in cases(&key, &other)? {
        let _ = write!(out, "\ncase = {}\n", c.name);
        if c.public != key.public_key() {
            let _ = writeln!(out, "public = {}", hex(&c.public));
        }
        let _ = write!(
            out,
            "request = {}\nanswer = {}\ntoken = {}\nexpect = {}\n",
            hex(&c.request),
            hex(&c.answer),
            c.token,
            c.expect
        );
        if c.expect == "ok" {
            let said = answer::peek(&c.token).ok_or("no payload")?;
            let id = said.request_id.unwrap_or_else(|| "-".into());
            let _ = write!(out, "request_id = {id}\nstatus = {}\n", said.status);
        }
    }
    print!("{out}");
    Ok(())
}
