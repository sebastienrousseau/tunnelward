// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn values_survive_encoding_and_forms_decode() {
    let value = "https://gw.example/cb?a=1&b=é ü";
    let encoded = encode(value);
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~%".contains(&b);
    assert!(encoded.bytes().all(unreserved), "{encoded}");
    let query = format!("x=1&redirect_uri={encoded}&y");
    assert_eq!(field(&query, "redirect_uri").as_deref(), Some(value));
    assert_eq!(field("a=b+c%21", "a").as_deref(), Some("b c!"));
    assert_eq!(field("a=%zz", "a"), None);
    assert_eq!(field("a=%e", "a"), None);
    assert_eq!(field("a=1", "b"), None);
}

#[test]
fn html_is_escaped() {
    assert_eq!(
        escape(r#"<script>"x" & 'y'</script>"#),
        "&lt;script&gt;&quot;x&quot; &amp; &#39;y&#39;&lt;/script&gt;"
    );
}
