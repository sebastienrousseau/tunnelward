// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::Error;

#[test]
fn each_error_says_what_went_wrong() {
    let said = [
        (Error::Envelope("x"), "attestation envelope: x"),
        (Error::Unsigned, "no signature by a trusted key"),
        (Error::Statement("x".into()), "not a passmcp statement: x"),
        (Error::Revoked, "the attestation is revoked"),
        (
            Error::Expired,
            "the attestation is older than the route allows",
        ),
        (Error::Future, "the attestation is dated in the future"),
        (
            Error::Target("x".into()),
            "the attestation is for another server: x",
        ),
        (
            Error::Server("x".into()),
            "the attestation names another server: x",
        ),
        (
            Error::Verdicts("x".into()),
            "the verdicts do not meet the route's rule: x",
        ),
        (
            Error::Scope("r".into()),
            "signed by a key not trusted for route r",
        ),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
    // Only the four errors without detail have a fixed message.
    assert_eq!(Error::Scope("r".into()).fixed(), "");
}
