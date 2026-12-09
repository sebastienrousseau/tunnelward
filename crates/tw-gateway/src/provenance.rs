// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The first parts of a request's provenance (FR-14): its request id,
//! and what the client declares about itself. Declared fields are
//! evidence, never identity.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::HeaderMap;

/// The header carrying a request's id, to the connector and back to the
/// client.
pub(crate) const REQUEST_ID: http::HeaderName = http::HeaderName::from_static("tw-request-id");

/// Longest declared header value kept, in bytes.
const MAX_DECLARED: usize = 256;

/// Crockford's base32 alphabet, as ULIDs use it.
const BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A new ULID: 48 bits of milliseconds since 1970, then 80 random bits,
/// as 26 characters that sort by time.
pub(crate) fn request_id() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut random = [0_u8; 10];
    // Without randomness the id is still unique enough per millisecond
    // for logs; it is never a secret.
    let _filled = SystemRandom::new().fill(&mut random);
    let tail = random
        .iter()
        .fold(0_u128, |acc, b| acc << 8 | u128::from(*b));
    let value = (millis & 0xffff_ffff_ffff) << 80 | tail;
    (0..26)
        .rev()
        .map(|i| char::from(BASE32[usize::try_from(value >> (i * 5) & 31).unwrap_or(0)]))
        .collect()
}

/// A W3C trace context `traceparent` (version 00): lower-case hex,
/// non-zero trace and parent ids. Anything else is ignored, not trusted.
pub(crate) fn valid_traceparent(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    let hex = |s: &str, len: usize| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let nonzero = |s: &str| s.bytes().any(|b| b != b'0');
    matches!(parts.as_slice(), [version, trace, parent, flags]
        if hex(version, 2) && *version != "ff" && hex(trace, 32) && nonzero(trace)
            && hex(parent, 16) && nonzero(parent) && hex(flags, 2))
}

/// A header's value as text, cut to [`MAX_DECLARED`] bytes on a character
/// boundary, if present and visible ASCII.
pub(crate) fn declared(headers: &HeaderMap, name: &str) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    let mut end = value.len().min(MAX_DECLARED);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Some(value[..end].to_owned())
}

/// The trace a request's span belongs to (W3C trace context): the
/// client's trace when it sent a well-formed `traceparent`, else a new
/// one. The span id is the gateway's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// 32 lower-case hex digits.
    pub trace_id: String,
    /// The gateway's span: 16 lower-case hex digits.
    pub span_id: String,
    /// The client's span, when it sent a `traceparent`.
    pub parent_span_id: Option<String>,
}

impl Trace {
    /// The trace continuing `traceparent` (already checked), or a new one.
    pub(crate) fn of(traceparent: Option<&str>) -> Self {
        let parts = traceparent.map(|t| t.split('-').collect::<Vec<_>>());
        let (trace_id, parent) = match parts.as_deref() {
            Some([_, trace, parent, _]) => ((*trace).to_owned(), Some((*parent).to_owned())),
            _ => (random_hex(16), None),
        };
        Self {
            trace_id,
            span_id: random_hex(8),
            parent_span_id: parent,
        }
    }

    /// The `traceparent` naming the gateway's span as the parent.
    #[must_use]
    pub fn traceparent(&self) -> String {
        format!("00-{}-{}-01", self.trace_id, self.span_id)
    }
}

/// `bytes` random bytes as lower-case hex, never all zero.
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0_u8; bytes];
    let _filled = SystemRandom::new().fill(&mut buf);
    if buf.iter().all(|b| *b == 0)
        && let Some(last) = buf.last_mut()
    {
        *last = 1;
    }
    tunnelward_audit::hex(&buf)
}

/// The `traceparent` header, if it is well formed.
pub(crate) fn traceparent(headers: &HeaderMap) -> Option<String> {
    declared(headers, "traceparent").filter(|t| valid_traceparent(t))
}

#[cfg(test)]
#[path = "provenance_tests.rs"]
mod tests;
