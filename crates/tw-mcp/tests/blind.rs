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
