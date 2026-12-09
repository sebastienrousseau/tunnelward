// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn bodies_are_one_message_or_a_batch() {
    assert_eq!(
        messages(br#"{"jsonrpc":"2.0","method":"ping","id":1}"#).map(|m| m.1),
        Ok(false)
    );
    assert_eq!(
        messages(br#"[{"jsonrpc":"2.0","method":"x"}]"#).map(|m| m.1),
        Ok(true)
    );
    assert!(messages(b"[]").is_err());
    assert!(messages(b"42").is_err());
    assert!(messages(b"nope").is_err());
}

#[test]
fn requests_have_a_method_and_an_id() {
    assert!(is_request(&serde_json::json!({"method": "x", "id": 1})));
    assert!(!is_request(&serde_json::json!({"method": "x"})));
    assert!(!is_request(&serde_json::json!({"method": "x", "id": null})));
    assert!(!is_request(&serde_json::json!({"id": 1, "result": {}})));
}

#[test]
fn session_ids_are_128_bits_of_hex() -> Result<(), String> {
    let (a, b) = (new_id()?, new_id()?);
    assert_eq!(a.len(), 32);
    assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a, b);
    Ok(())
}
