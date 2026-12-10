// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn markup_is_escaped() {
    assert_eq!(
        escape("<a href=\"x\" onclick='y'>&</a>"),
        "&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;&lt;/a&gt;"
    );
}

#[test]
fn query_values_round_trip() {
    for text in ["R-1", "a b&c=d", "/mcp/files?x", "é", "%41"] {
        assert_eq!(decode(&encode(text)).as_deref(), Some(text));
    }
    assert_eq!(decode("a+b%2Fc").as_deref(), Some("a b/c"));
    assert_eq!(decode("%4"), None, "a cut escape");
    assert_eq!(decode("%zz"), None, "not hex");
    assert_eq!(decode("%ff"), None, "not UTF-8");
}

#[test]
fn pages_carry_the_security_headers() {
    let answer = page(Page::Audit, "x<y", "");
    let headers = answer.headers();
    assert!(
        headers["content-security-policy"]
            .to_str()
            .is_ok_and(|p| p.contains("default-src 'none'"))
    );
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
}
