// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connector-signed answers (ADR 0023): a token over the request and
//! answer digests that a gateway, holding no connector key, cannot make
//! again once it has changed either body.

use tunnelward_crypto::composite::SigningKey;
use tunnelward_mcp::answer::{self, Answer, AnswerError};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const REQUEST: &[u8] =
    br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"balance"}}"#;
const ANSWER: &[u8] =
    br#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"42"}]}}"#;

/// The label every verifier knows, before the payload.
const LABEL: &[u8] = b"tunnelward answer v1\0";

fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// `payload` signed as a token by `key`, bypassing [`answer::sign`],
/// which writes only its own well-formed payloads.
fn raw(key: &SigningKey, payload: &[u8]) -> Res<String> {
    let signature = key.sign(&[LABEL, payload].concat())?;
    Ok(format!("{}.{}", b64url(payload), b64url(&signature)))
}

/// `answer`'s payload with every field set as given.
fn payload(answer: &Answer) -> Res<Vec<u8>> {
    Ok(serde_json::to_vec(answer)?)
}

fn signed(key: &SigningKey) -> Res<String> {
    let answer = Answer::new(
        Some("01JC0000000000000000000000".into()),
        REQUEST,
        ANSWER,
        200,
    );
    Ok(answer::sign(key, &answer)?)
}

#[test]
fn the_agent_checks_the_answer_it_got_against_the_connector_s_key() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let token = signed(&key)?;
    let checked = answer::check(&key.public_key(), &token, REQUEST, ANSWER)?;
    assert_eq!(checked.v, 1);
    assert_eq!(checked.key, answer::key_id(&key.public_key()));
    assert_eq!(
        checked.request_id.as_deref(),
        Some("01JC0000000000000000000000")
    );
    assert_eq!(checked.answer_digest, answer::digest(ANSWER));
    assert_eq!(checked.status, 200);
    assert!(checked.issued > 0);
    Ok(())
}

#[test]
fn an_answer_the_gateway_changed_fails() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let token = signed(&key)?;
    let changed = String::from_utf8(ANSWER.to_vec())?.replace("42", "43");
    assert_eq!(
        answer::check(&key.public_key(), &token, REQUEST, changed.as_bytes()),
        Err(AnswerError::Answer)
    );
    let other = String::from_utf8(REQUEST.to_vec())?.replace("balance", "transfer");
    assert_eq!(
        answer::check(&key.public_key(), &token, other.as_bytes(), ANSWER),
        Err(AnswerError::Request)
    );
    Ok(())
}

#[test]
fn a_token_the_gateway_made_again_fails() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let (gateway, _) = SigningKey::generate()?;
    let changed = br#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"43"}]}}"#;
    let mut forged = Answer::new(None, REQUEST, changed, 200);
    forged.v = 1;
    forged.issued = 1;
    forged.key = answer::key_id(&key.public_key());
    let token = raw(&gateway, &payload(&forged)?)?;
    assert_eq!(
        answer::check(&key.public_key(), &token, REQUEST, changed),
        Err(AnswerError::Signature)
    );
    let token = signed(&key)?;
    let (payload, signature) = token.split_once('.').ok_or("no dot")?;
    let cut = format!("{payload}.{}", &signature[..signature.len() - 8]);
    assert_eq!(
        answer::verify(&key.public_key(), &cut),
        Err(AnswerError::Signature)
    );
    Ok(())
}

#[test]
fn a_token_under_another_key_id_fails() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let mut lying = Answer::new(None, REQUEST, ANSWER, 200);
    lying.v = 1;
    lying.issued = 1;
    lying.key = "0000000000000000".into();
    let token = raw(&key, &payload(&lying)?)?;
    assert_eq!(
        answer::verify(&key.public_key(), &token),
        Err(AnswerError::Key)
    );
    Ok(())
}

#[test]
fn what_is_not_a_token_says_so() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let public = key.public_key();
    // Over the 16 KiB limit, though it would decode: refused unread.
    let long = format!("{}.{}", "A".repeat(16 * 1024), "AAAA");
    for text in ["", "x", "!.!", "AAAAA.AAAA", "AAAA.!", "AAAA.AAAAA", &long] {
        assert_eq!(
            answer::verify(&public, text),
            Err(AnswerError::Malformed),
            "{text:.20}"
        );
    }
    assert_eq!(
        answer::verify(&public, &raw(&key, b"[1]")?),
        Err(AnswerError::Payload)
    );
    let two =
        br#"{"v":2,"issued":1,"key":"k","request_digest":"","answer_digest":"","status":200}"#;
    assert_eq!(
        answer::verify(&public, &raw(&key, two)?),
        Err(AnswerError::Payload)
    );
    Ok(())
}

#[test]
fn a_gateway_reads_what_a_token_names_without_a_key() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let token = signed(&key)?;
    let peeked = answer::peek(&token).ok_or("no payload")?;
    assert_eq!(peeked.answer_digest, answer::digest(ANSWER));
    assert_eq!(peeked.key, answer::key_id(&key.public_key()));
    assert_eq!(answer::peek("not a token"), None);
    assert_eq!(answer::peek("!.x"), None);
    let long = format!(
        "{}.{}",
        token.split_once('.').ok_or("dot")?.0,
        "A".repeat(16 * 1024)
    );
    assert_eq!(answer::peek(&long), None, "over the limit, unread");
    Ok(())
}

#[test]
fn a_set_issue_time_is_kept() -> Res<()> {
    let (key, _) = SigningKey::generate()?;
    let mut answer = Answer::new(None, REQUEST, ANSWER, 200);
    answer.issued = 42;
    let token = answer::sign(&key, &answer)?;
    assert_eq!(answer::verify(&key.public_key(), &token)?.issued, 42);
    Ok(())
}

#[test]
fn each_refusal_says_why() {
    let said = [
        (AnswerError::Malformed, "not an answer token"),
        (
            AnswerError::Signature,
            "the signature does not verify under the connector's key",
        ),
        (
            AnswerError::Payload,
            "not an answer token of a known version",
        ),
        (AnswerError::Key, "signed by another key"),
        (
            AnswerError::Request,
            "the request is not the one the connector got",
        ),
        (
            AnswerError::Answer,
            "the answer is not the one the connector sent",
        ),
        (AnswerError::Sign("no entropy".into()), "no entropy"),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
}
