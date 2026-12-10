// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::parse;

const NEW: Option<&str> = Some("2026-07-28");
const OLD: Option<&str> = Some("2025-06-18");
const CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{}}}"#;
const READ: &str =
    r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///a b.txt"}}"#;
const PROMPT: &str =
    r#"{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"résumé"}}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#;
const NOTE: &str = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#;
const ANSWER: &str = r#"{"jsonrpc":"2.0","id":5,"result":{}}"#;

fn check_body(
    body: &str,
    version: Option<&str>,
    method: Option<&str>,
    name: Option<&str>,
) -> Result<(), HeaderMismatch> {
    let envelope = parse(body.as_bytes()).unwrap();
    check(
        Mirrored {
            version,
            method,
            name,
        },
        &envelope,
    )
}

#[test]
fn a_stateless_request_whose_headers_mirror_its_body_passes() {
    assert_eq!(
        check_body(CALL, NEW, Some("tools/call"), Some("get_weather")),
        Ok(())
    );
    assert_eq!(check_body(LIST, NEW, Some("tools/list"), None), Ok(()));
    assert_eq!(
        check_body(
            READ,
            NEW,
            Some("resources/read"),
            Some("=?base64?ZmlsZTovLy9hIGIudHh0?=")
        ),
        Ok(()),
        "an encoded value is compared decoded"
    );
    assert_eq!(
        check_body(
            PROMPT,
            NEW,
            Some("prompts/get"),
            Some("=?base64?csOpc3Vtw6k=?=")
        ),
        Ok(()),
        "non-ASCII, padded"
    );
    assert_eq!(
        check_body(
            PROMPT,
            NEW,
            Some("prompts/get"),
            Some("=?base64?csOpc3Vtw6k?=")
        ),
        Ok(()),
        "padding is optional"
    );
}

#[test]
fn headers_that_name_another_call_are_refused() {
    assert_eq!(
        check_body(CALL, NEW, Some("tools/call"), Some("read_file")),
        Err(HeaderMismatch::Differs(NAME_HEADER))
    );
    assert_eq!(
        check_body(CALL, NEW, Some("tools/list"), Some("get_weather")),
        Err(HeaderMismatch::Differs(METHOD_HEADER))
    );
    assert_eq!(
        check_body(CALL, NEW, Some("Tools/Call"), Some("get_weather")),
        Err(HeaderMismatch::Differs(METHOD_HEADER)),
        "values are case-sensitive"
    );
    assert_eq!(
        check_body(
            CALL,
            NEW,
            Some("tools/call"),
            Some("=?base64?cmVhZF9maWxl?=")
        ),
        Err(HeaderMismatch::Differs(NAME_HEADER)),
        "an encoded name for another tool"
    );
}

#[test]
fn an_older_client_that_sends_a_header_is_held_to_it() {
    assert_eq!(
        check_body(CALL, OLD, Some("tools/call"), Some("read_file")),
        Err(HeaderMismatch::Differs(NAME_HEADER))
    );
    assert_eq!(
        check_body(CALL, None, None, Some("read_file")),
        Err(HeaderMismatch::Differs(NAME_HEADER))
    );
}

#[test]
fn the_revision_requires_both_headers_on_requests() {
    assert_eq!(
        check_body(CALL, NEW, None, Some("get_weather")),
        Err(HeaderMismatch::Missing(METHOD_HEADER))
    );
    assert_eq!(
        check_body(CALL, NEW, Some("tools/call"), None),
        Err(HeaderMismatch::Missing(NAME_HEADER))
    );
    assert_eq!(
        check_body(CALL, Some("2027-01-01"), None, None),
        Err(HeaderMismatch::Missing(METHOD_HEADER)),
        "a later revision is held to the same rule"
    );
}

#[test]
fn clients_before_the_revision_need_no_headers() {
    for version in [OLD, None] {
        for body in [CALL, READ, PROMPT, LIST, NOTE, ANSWER] {
            assert_eq!(check_body(body, version, None, None), Ok(()), "{body}");
        }
    }
}

#[test]
fn notifications_and_answers_need_no_headers_but_must_not_contradict() {
    assert_eq!(check_body(NOTE, NEW, None, None), Ok(()));
    assert_eq!(check_body(ANSWER, NEW, None, None), Ok(()));
    assert_eq!(
        check_body(NOTE, NEW, Some("notifications/cancelled"), None),
        Ok(())
    );
    assert_eq!(
        check_body(NOTE, NEW, Some("tools/call"), None),
        Err(HeaderMismatch::Differs(METHOD_HEADER))
    );
    assert_eq!(
        check_body(ANSWER, NEW, Some("tools/call"), None),
        Err(HeaderMismatch::Differs(METHOD_HEADER))
    );
}

#[test]
fn a_batch_cannot_be_mirrored() {
    let batch = format!("[{CALL},{LIST}]");
    assert_eq!(check_body(&batch, OLD, None, None), Ok(()));
    assert_eq!(
        check_body(&batch, OLD, Some("tools/call"), None),
        Err(HeaderMismatch::Differs(METHOD_HEADER))
    );
    assert_eq!(
        check_body(&batch, NEW, None, None),
        Err(HeaderMismatch::Missing(METHOD_HEADER))
    );
}

#[test]
fn an_encoded_value_that_does_not_decode_is_refused() {
    for bad in ["=?base64?!!!!?=", "=?base64?_-8?=", "=?base64?/w==?="] {
        assert_eq!(
            check_body(CALL, NEW, Some("tools/call"), Some(bad)),
            Err(HeaderMismatch::Undecodable(NAME_HEADER)),
            "{bad}"
        );
    }
    assert_eq!(
        check_body(
            CALL,
            NEW,
            Some("tools/call"),
            Some("=?BASE64?Z2V0X3dlYXRoZXI=?=")
        ),
        Err(HeaderMismatch::Differs(NAME_HEADER)),
        "the markers are lowercase: anything else is a plain value"
    );
}

#[test]
fn the_body_names_what_each_header_mirrors() {
    let target = |body: &str| parse(body.as_bytes()).unwrap().messages[0].target.clone();
    assert_eq!(target(CALL).as_deref(), Some("get_weather"));
    assert_eq!(target(READ).as_deref(), Some("file:///a b.txt"));
    assert_eq!(target(PROMPT).as_deref(), Some("résumé"));
    assert_eq!(target(LIST), None);
}

/// The revision mirrors `Mcp-Name` for `tools/call`, `resources/read` and
/// `prompts/get` only. An extension's method may send it too (passmcp
/// sends a task's id on `tasks/get`): there it mirrors nothing the
/// gateway knows, so it is passed on, never called a contradiction.
#[test]
fn a_name_on_a_method_that_mirrors_none_is_left_alone() {
    const TASK: &str = r#"{"jsonrpc":"2.0","id":6,"method":"tasks/get","params":{"taskId":"t-1"}}"#;
    assert_eq!(
        check_body(TASK, NEW, Some("tasks/get"), Some("t-1")),
        Ok(())
    );
    assert_eq!(
        check_body(LIST, NEW, Some("tools/list"), Some("anything")),
        Ok(()),
        "tools/list mirrors no name either"
    );
    assert_eq!(
        check_body(CALL, NEW, Some("tools/call"), Some("read_file")),
        Err(HeaderMismatch::Differs(NAME_HEADER)),
        "a mirrored method's name is still held to its body"
    );
}
