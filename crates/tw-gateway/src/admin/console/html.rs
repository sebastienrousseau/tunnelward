// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The console's HTML: escaping, query decoding, the page frame and its
//! one stylesheet. Every value from a request or the log goes through
//! [`escape`] or [`encode`]; the pages run no script, and their
//! Content-Security-Policy allows none.

use std::fmt::Write;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::Full;

use super::super::Answer;

/// Allows the stylesheet and form posts to this origin, and nothing else.
const POLICY: &str = "default-src 'none'; style-src 'self'; img-src 'none'; \
                      form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The stylesheet, at `/console/style.css`. Text and focus contrast meet
/// WCAG 2.2 AA in light and dark schemes.
pub(super) const STYLE: &str = "\
:root { color-scheme: light dark; --fg: #1a1a1a; --bg: #ffffff; --muted: #4a4a4a; \
--line: #8a8a8a; --link: #0b57a4; --bad: #a3141b; --focus: #0b57a4; }
@media (prefers-color-scheme: dark) { :root { --fg: #f0f0f0; --bg: #161616; \
--muted: #c4c4c4; --line: #8a8a8a; --link: #8cc4ff; --bad: #ff9e9e; --focus: #8cc4ff; } }
body { font: 1rem/1.5 system-ui, sans-serif; color: var(--fg); background: var(--bg); \
margin: 0 auto; max-width: 80rem; padding: 0 1rem 2rem; }
a { color: var(--link); }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
.skip { position: absolute; left: -100vw; }
.skip:focus { position: static; }
nav ul { list-style: none; display: flex; gap: 1.5rem; padding: 0; }
nav a[aria-current] { font-weight: 700; }
.scroll { overflow-x: auto; margin: 1rem 0; }
table { border-collapse: collapse; width: 100%; }
caption { text-align: left; font-weight: 600; padding: .5rem 0; }
th, td { border-bottom: 1px solid var(--line); padding: .35rem .5rem; text-align: left; \
vertical-align: top; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
code, pre { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
pre { white-space: pre-wrap; margin: 0; }
form { display: grid; grid-template-columns: repeat(auto-fill, minmax(14rem, 1fr)); gap: .75rem; }
label { display: block; font-weight: 600; }
input, select, button { font: inherit; padding: .3rem; width: 100%; box-sizing: border-box; \
border: 1px solid var(--line); color: var(--fg); background: var(--bg); }
button { width: auto; padding: .4rem 1.2rem; align-self: end; cursor: pointer; }
.hint { color: var(--muted); font-size: .9rem; }
.error { color: var(--bad); font-weight: 600; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .25rem 1rem; }
dt { font-weight: 600; }
dd { margin: 0; }
";

/// The console's pages, for the navigation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
    Audit,
}

/// `text` with `& < > " '` escaped, for element text and quoted
/// attributes.
pub(super) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// `text` percent-encoded for a query value: only unreserved characters
/// stay as they are.
pub(super) fn encode(text: &str) -> String {
    text.bytes()
        .fold(String::with_capacity(text.len()), |mut out, b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                out.push(char::from(b));
            } else {
                let _infallible = write!(out, "%{b:02X}");
            }
            out
        })
}

/// A form value decoded: `+` is a space and `%XX` a byte. `None` when
/// an escape is broken or the bytes are not UTF-8.
pub(super) fn decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.bytes();
    while let Some(b) = rest.next() {
        bytes.push(match b {
            b'+' => b' ',
            b'%' => {
                let hex = [rest.next()?, rest.next()?];
                u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?
            }
            _ => b,
        });
    }
    String::from_utf8(bytes).ok()
}

/// The value of `key` in `query`, decoded; `None` when absent or empty.
pub(super) fn field(query: &str, key: &str) -> Result<Option<String>, ()> {
    match super::super::param(query, key) {
        None | Some("") => Ok(None),
        Some(raw) => decode(raw).map(Some).ok_or(()),
    }
}

fn nav(current: Page) -> String {
    let link = |page: Page, href: &str, name: &str| {
        let mark = if page == current {
            " aria-current=\"page\""
        } else {
            ""
        };
        format!("<li><a href=\"{href}\"{mark}>{name}</a></li>")
    };
    format!(
        "<nav aria-label=\"Console\"><ul>{}{}</ul></nav>",
        link(Page::Overview, "/console", "Overview"),
        link(Page::Audit, "/console/audit", "Audit log")
    )
}

/// A whole page: `title` (already plain text) and `body` (already
/// escaped HTML).
pub(super) fn page(current: Page, title: &str, body: &str) -> Answer {
    let title = escape(title);
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title} - Tunnelward console</title>\n\
         <link rel=\"stylesheet\" href=\"/console/style.css\">\n</head>\n<body>\n\
         <a class=\"skip\" href=\"#main\">Skip to content</a>\n\
         <header><p>Tunnelward console <span class=\"hint\">(read-only)</span></p>{}</header>\n\
         <main id=\"main\">\n<h1>{title}</h1>\n{body}\n</main>\n</body>\n</html>\n",
        nav(current)
    );
    respond(
        StatusCode::OK,
        "text/html; charset=utf-8",
        html.into_bytes(),
    )
}

/// An answer with the console's headers.
pub(super) fn respond(status: StatusCode, kind: &'static str, body: Vec<u8>) -> Answer {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("content-security-policy", HeaderValue::from_static(POLICY));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    response
}

/// A page that only says what went wrong.
pub(super) fn problem(status: StatusCode, current: Page, title: &str, what: &str) -> Answer {
    let mut answer = page(
        current,
        title,
        &format!("<p class=\"error\">{}</p>", escape(what)),
    );
    *answer.status_mut() = status;
    answer
}

#[cfg(test)]
mod tests {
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
}
