// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Gateway-blind mode's edges: what is left alone, what is refused, and
//! what each refusal says.

use serde_json::json;
use tunnelward_crypto::xwing::PrivateKeyXWing;
use tunnelward_mcp::blind::{BlindError, open_call, seal_answer, seal_call};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn sealed_call(key: &PrivateKeyXWing) -> Res<Vec<u8>> {
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"pay","arguments":{"to":"alice"}}});
    Ok(seal_call(call.to_string().as_bytes(), key.public_key())?.0)
}

#[test]
fn what_is_not_a_sealed_call_is_left_to_the_connector() -> Res<()> {
    let key = PrivateKeyXWing::generate()?;
    let initialize = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
    assert!(open_call(b"not json", &key)?.is_none());
    assert!(open_call(initialize.to_string().as_bytes(), &key)?.is_none());
    Ok(())
}

#[test]
fn a_call_sealed_to_another_key_does_not_open() -> Res<()> {
    let (key, other) = (PrivateKeyXWing::generate()?, PrivateKeyXWing::generate()?);
    let err = open_call(&sealed_call(&key)?, &other)
        .err()
        .ok_or("opened")?;
    let BlindError::Crypto(cause) = &err else {
        return Err(format!("{err:?}").into());
    };
    assert_eq!(err.to_string(), cause.to_string());
    Ok(())
}

#[test]
fn an_answer_with_both_result_and_error_is_not_sealed() -> Res<()> {
    let key = PrivateKeyXWing::generate()?;
    let (_, response) = open_call(&sealed_call(&key)?, &key)?.ok_or("not opened")?;
    let both = json!({"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}});
    let err = seal_answer(both.to_string().as_bytes(), &response).err();
    assert_eq!(err, Some(BlindError::NotAnAnswer));
    Ok(())
}

#[test]
fn each_refusal_says_what_went_wrong() {
    let said = [
        (
            BlindError::NotACall,
            "gateway-blind mode seals one tools/call at a time",
        ),
        (BlindError::NotAnAnswer, "not a JSON-RPC answer"),
        (BlindError::Malformed("enc"), "sealed value: enc"),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
}

/// Unpadded base64url, as the sealed fields carry it.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n =
            (chunk.iter().enumerate()).fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        out.extend((0..=chunk.len()).map(|i| char::from(A[(n >> (18 - 6 * i) & 63) as usize])));
    }
    out
}

/// A tools/call to `pay` whose arguments are `sealed`.
fn call_with(sealed: &serde_json::Value) -> Vec<u8> {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"pay","arguments":{"tw_blind": sealed}}})
    .to_string()
    .into_bytes()
}

#[test]
fn the_agent_seals_only_a_tools_call_with_a_named_tool_to_an_x_wing_key() -> Res<()> {
    let key = PrivateKeyXWing::generate()?;
    for body in [
        b"not json".to_vec(),
        json!({"method":"tools/call"}).to_string().into_bytes(),
        json!({"method":"tools/call","params":[]})
            .to_string()
            .into_bytes(),
        json!({"method":"tools/call","params":{}})
            .to_string()
            .into_bytes(),
        json!({"method":"tools/call","params":{"name":7}})
            .to_string()
            .into_bytes(),
    ] {
        let err = seal_call(&body, key.public_key()).err();
        assert_eq!(
            err,
            Some(BlindError::NotACall),
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    let call = json!({"method":"tools/call","params":{"name":"pay"}}).to_string();
    let err = seal_call(call.as_bytes(), &[0; 12]).err();
    assert!(matches!(err, Some(BlindError::Crypto(_))), "{err:?}");
    Ok(())
}

#[test]
fn a_sealed_call_that_does_not_open_says_which_part() -> Res<()> {
    let key = PrivateKeyXWing::generate()?;
    let real = tunnelward_crypto::blind::seal(key.public_key(), b"tools/call\0pay", b"not json")?;
    let (enc, ct) = (b64(&real.enc), b64(&real.ciphertext));
    for (sealed, part) in [
        (json!({"v": 1, "ct": ct}), "enc"),
        (json!({"v": 1, "enc": enc}), "ct"),
        (json!({"v": 1, "enc": "****", "ct": ct}), "enc"),
        (json!({"v": 1, "enc": enc, "ct": ct}), "arguments"),
        (json!({"v": 2, "enc": enc, "ct": ct}), "unknown version"),
    ] {
        let err = open_call(&call_with(&sealed), &key).err();
        assert_eq!(err, Some(BlindError::Malformed(part)), "{sealed}");
    }
    Ok(())
}

#[test]
fn only_an_answer_with_an_id_and_one_outcome_is_sealed() -> Res<()> {
    let key = PrivateKeyXWing::generate()?;
    let (_, response) = open_call(&sealed_call(&key)?, &key)?.ok_or("not opened")?;
    for body in [
        b"not json".to_vec(),
        json!([1]).to_string().into_bytes(),
        json!({"jsonrpc":"2.0","result":{}})
            .to_string()
            .into_bytes(),
    ] {
        let err = seal_answer(&body, &response).err();
        assert_eq!(
            err,
            Some(BlindError::NotAnAnswer),
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    Ok(())
}

#[test]
fn a_sealed_answer_that_does_not_open_says_why() -> Res<()> {
    use tunnelward_mcp::blind::open_answer;
    let key = PrivateKeyXWing::generate()?;
    let (_, response) = open_call(&sealed_call(&key)?, &key)?.ok_or("not opened")?;
    let answer =
        |result: serde_json::Value| json!({"jsonrpc":"2.0","id":1,"result": result}).to_string();
    let not_json = b64(&response.seal(b"not json")?);
    for (body, want) in [
        ("not json".to_owned(), BlindError::NotAnAnswer),
        (
            json!({"jsonrpc":"2.0","result":{}}).to_string(),
            BlindError::NotAnAnswer,
        ),
        (
            json!({"jsonrpc":"2.0","id":1}).to_string(),
            BlindError::NotAnAnswer,
        ),
        (
            answer(json!({"content": []})),
            BlindError::Malformed("not sealed"),
        ),
        (
            answer(json!({"tw_blind": {"v": 2, "ct": "AA"}})),
            BlindError::Malformed("unknown version"),
        ),
        (
            answer(json!({"tw_blind": {"v": 1, "ct": not_json}})),
            BlindError::Malformed("answer"),
        ),
    ] {
        assert_eq!(
            open_answer(body.as_bytes(), &response).err(),
            Some(want),
            "{body}"
        );
    }
    let tampered = answer(json!({"tw_blind": {"v": 1, "ct": "AAAAAAAAAAAAAAAAAAAAAA"}}));
    let err = open_answer(tampered.as_bytes(), &response).err();
    assert!(matches!(err, Some(BlindError::Crypto(_))), "{err:?}");
    Ok(())
}
