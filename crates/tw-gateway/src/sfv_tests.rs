// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn signature_input_parses_and_reserialises_canonically() {
    let text = r#"sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="k";alg="ed25519";tag="web-bot-auth""#;
    let dict = dictionary(text).unwrap_or_default();
    let [(label, Member::InnerList(items, list))] = dict.as_slice() else {
        panic!("{dict:?}");
    };
    assert_eq!(label, "sig2");
    assert_eq!(items.len(), 2);
    assert_eq!(
        inner_list(items, list),
        text.strip_prefix("sig2=").unwrap_or_default()
    );
}

#[test]
fn items_of_each_kind_parse() {
    let dict = dictionary(r#"a=1, b="x\"y", c=tok, d=:aGk=:, e=?0, f"#).unwrap_or_default();
    let bares: Vec<&Bare> = dict
        .iter()
        .filter_map(|(_, m)| match m {
            Member::Item(i) => Some(&i.bare),
            Member::InnerList(..) => None,
        })
        .collect();
    assert_eq!(
        bares,
        [
            &Bare::Integer(1),
            &Bare::String("x\"y".into()),
            &Bare::Token("tok".into()),
            &Bare::Bytes(b"hi".to_vec()),
            &Bare::Boolean(false),
            &Bare::Boolean(true),
        ]
    );
}

#[test]
fn malformed_fields_are_refused() {
    for bad in [
        "A=1",
        "a=",
        "a=(1 2",
        "a=\"open",
        "a=1,,b=2",
        "a=1234567890123456",
        "a=:!!:",
    ] {
        assert_eq!(dictionary(bad), None, "{bad}");
    }
    assert_eq!(item("\"one\" extra"), None);
    assert!(item("\"https://x\"").is_some());
}
