// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

fn connector() -> PrivateKeyXWing {
    PrivateKeyXWing::generate().unwrap()
}

#[test]
fn a_call_and_its_answer_cross_the_gateway_sealed() {
    let key = connector();
    let call = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"transfer","arguments":{"to":"alice","amount":5},"_meta":{"x":1}}}"#;
    let (sent, response_key) = seal_call(call, key.public_key()).unwrap();
    let on_the_wire: Value = serde_json::from_slice(&sent).unwrap();
    assert_eq!(
        on_the_wire["params"]["name"], "transfer",
        "the gateway sees the tool"
    );
    assert_eq!(on_the_wire["params"]["_meta"]["x"], 1);
    assert!(
        !String::from_utf8_lossy(&sent).contains("alice"),
        "but not the arguments"
    );

    let (opened, connector_key) = open_call(&sent, &key).unwrap().unwrap();
    let opened: Value = serde_json::from_slice(&opened).unwrap();
    assert_eq!(
        opened["params"]["arguments"],
        json!({"to":"alice","amount":5})
    );

    let answer = br#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"sent 5 to alice"}]}}"#;
    let sealed = seal_answer(answer, &connector_key).unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("alice"));
    let back: Value =
        serde_json::from_slice(&open_answer(&sealed, &response_key).unwrap()).unwrap();
    assert_eq!(back, serde_json::from_slice::<Value>(answer).unwrap());
}

#[test]
fn a_renamed_tool_or_a_plain_call_is_handled_safely() {
    let key = connector();
    let call = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"transfer","arguments":{}}}"#;
    let (sent, _) = seal_call(call, key.public_key()).unwrap();
    let renamed = String::from_utf8(sent)
        .unwrap()
        .replace("\"transfer\"", "\"read_balance\"");
    assert_eq!(
        open_call(renamed.as_bytes(), &key).unwrap_err(),
        BlindError::Crypto(HpkeError::Open)
    );
    let plain = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":1}}}"#;
    assert!(
        open_call(plain, &key).unwrap().is_none(),
        "an unsealed call passes through"
    );
    assert!(open_call(b"not json", &key).unwrap().is_none());
    let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}]"#;
    assert_eq!(
        seal_call(batch, key.public_key()).unwrap_err(),
        BlindError::NotACall
    );
    let v2 = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"tw_blind":{"v":2}}}}"#;
    assert_eq!(
        open_call(v2, &key).unwrap_err(),
        BlindError::Malformed("unknown version")
    );
}

#[test]
fn an_error_answer_is_sealed_too() {
    let key = connector();
    let call = br#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"x"}}"#;
    let (sent, response_key) = seal_call(call, key.public_key()).unwrap();
    let (_, connector_key) = open_call(&sent, &key).unwrap().unwrap();
    let error =
        br#"{"jsonrpc":"2.0","id":"a","error":{"code":-32000,"message":"account 42 is closed"}}"#;
    let sealed = seal_answer(error, &connector_key).unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("account 42"));
    let back: Value =
        serde_json::from_slice(&open_answer(&sealed, &response_key).unwrap()).unwrap();
    assert_eq!(back["error"]["message"], "account 42 is closed");
}
