// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The forwarding headers a connector sees (G12).
//!
//! Whatever forwarding headers the client sent are removed: the gateway
//! has already resolved the client (FR-11) and states it once, in
//! `Forwarded` and, unless turned off, the legacy `X-Forwarded-*` headers.
//! `Via` gains the gateway's own hop.

use std::fmt::Write as _;
use std::net::IpAddr;

use http::HeaderMap;
use http::header::{FORWARDED, HeaderName, HeaderValue, VIA};

const SPOOFABLE: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
];

/// How the gateway names itself and what it states.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stamp<'a> {
    pub(crate) client: IpAddr,
    pub(crate) proto: &'static str,
    pub(crate) host: Option<&'a str>,
    pub(crate) via: &'a str,
    pub(crate) http_version: &'static str,
    pub(crate) legacy: bool,
}

/// Replaces the forwarding headers in `headers` with `stamp`'s.
pub(crate) fn rewrite(headers: &mut HeaderMap, stamp: &Stamp<'_>) {
    for name in SPOOFABLE {
        headers.remove(*name);
    }
    insert(headers, FORWARDED, &forwarded_value(stamp));
    let via = via_value(headers, stamp);
    insert(headers, VIA, &via);
    if stamp.legacy {
        legacy(headers, stamp);
    }
}

fn forwarded_value(stamp: &Stamp<'_>) -> String {
    let client = match stamp.client {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("\"[{ip}]\""),
    };
    let mut value = format!("for={client};proto={}", stamp.proto);
    if let Some(host) = stamp.host.filter(|h| is_token_safe(h)) {
        let _ = write!(value, ";host=\"{host}\"");
    }
    value
}

/// The client's `Via` chain with the gateway's hop added.
fn via_value(headers: &HeaderMap, stamp: &Stamp<'_>) -> String {
    let hop = format!("{} {}", stamp.http_version, stamp.via);
    match headers.get(VIA).and_then(|v| v.to_str().ok()) {
        Some(existing) => format!("{existing}, {hop}"),
        None => hop,
    }
}

fn legacy(headers: &mut HeaderMap, stamp: &Stamp<'_>) {
    insert(
        headers,
        HeaderName::from_static("x-forwarded-for"),
        &stamp.client.to_string(),
    );
    insert(
        headers,
        HeaderName::from_static("x-forwarded-proto"),
        stamp.proto,
    );
    if let Some(host) = stamp.host {
        insert(headers, HeaderName::from_static("x-forwarded-host"), host);
    }
}

/// A host safe to put in a quoted `Forwarded` value.
fn is_token_safe(host: &str) -> bool {
    host.bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'[' | b']'))
}

fn insert(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

#[cfg(test)]
#[path = "forwarding_tests.rs"]
mod tests;
