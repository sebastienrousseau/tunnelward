// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The headers MCP 2026-07-28 mirrors from the body: `Mcp-Method` names
//! the JSON-RPC method and `Mcp-Name` the tool, prompt or resource, so a
//! router can act without reading the body.
//!
//! Anything that decides on the body must refuse a request whose headers
//! say otherwise: the policy would judge one call while a router or
//! server behind it acted on another. The revision makes both headers
//! required on requests; a client of an earlier revision may omit them,
//! but a header it does send must still match.

use std::borrow::Cow;

use crate::{Envelope, Kind, Message};

/// The method a request's body names.
pub const METHOD_HEADER: &str = "mcp-method";
/// The tool, prompt or resource a request's body names.
pub const NAME_HEADER: &str = "mcp-name";
/// The protocol revision the client speaks.
pub const VERSION_HEADER: &str = "mcp-protocol-version";
/// The first revision whose requests must carry the mirrored headers.
/// Revisions are dates, so a later one compares greater.
pub const MIRRORED_SINCE: &str = "2026-07-28";

/// Why a request's headers do not mirror its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderMismatch {
    /// The client's revision requires this header and it is absent.
    Missing(&'static str),
    /// This header names something the body does not.
    Differs(&'static str),
    /// This header's `=?base64?...?=` value is not base64 of UTF-8.
    Undecodable(&'static str),
}

/// What a request's headers say, each as sent.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct Mirrored<'a> {
    /// `MCP-Protocol-Version`.
    pub version: Option<&'a str>,
    /// `Mcp-Method`.
    pub method: Option<&'a str>,
    /// `Mcp-Name`, encoded or not.
    pub name: Option<&'a str>,
}

impl<'a> Mirrored<'a> {
    /// The three headers, as sent.
    #[must_use]
    pub const fn new(
        version: Option<&'a str>,
        method: Option<&'a str>,
        name: Option<&'a str>,
    ) -> Self {
        Self {
            version,
            method,
            name,
        }
    }

    fn required(&self) -> bool {
        is_stateless(self.version)
    }
}

/// Whether `version` (`MCP-Protocol-Version`) is 2026-07-28 or later: a
/// revision with no `initialize` and no session, whose requests each
/// stand alone and carry the mirrored headers.
#[must_use]
pub fn is_stateless(version: Option<&str>) -> bool {
    version.is_some_and(|v| v >= MIRRORED_SINCE)
}

/// Checks that `headers` mirror `envelope`: each header sent names what
/// the body does, and a request of revision 2026-07-28 or later carries
/// every header its method needs.
///
/// # Errors
///
/// The first header that is missing, names something else, or does not
/// decode.
pub fn check(headers: Mirrored<'_>, envelope: &Envelope) -> Result<(), HeaderMismatch> {
    match envelope.messages.as_slice() {
        [message] if !envelope.batch => check_one(headers, message),
        // A batch has no one method or name to mirror.
        _ if headers.method.is_some() => Err(HeaderMismatch::Differs(METHOD_HEADER)),
        _ if headers.name.is_some() => Err(HeaderMismatch::Differs(NAME_HEADER)),
        _ if headers.required() => Err(HeaderMismatch::Missing(METHOD_HEADER)),
        _ => Ok(()),
    }
}

fn check_one(headers: Mirrored<'_>, message: &Message) -> Result<(), HeaderMismatch> {
    // Only a request must carry the headers; anything may not contradict.
    let required = message.kind == Kind::Request && headers.required();
    mirrors(
        headers.method.map(Cow::Borrowed),
        message.method.as_deref(),
        required,
        METHOD_HEADER,
    )?;
    // `Mcp-Name` mirrors a field on three methods only; on any other (an
    // extension's, say) it names nothing the body is held to.
    if crate::envelope::named_field(message.method.as_deref()).is_none() {
        return Ok(());
    }
    let name = headers.name.map(decoded).transpose()?;
    let target = message.target.as_deref();
    mirrors(name, target, required && target.is_some(), NAME_HEADER)
}

/// Whether `header`, as sent, names `body`'s value: a header sent must
/// match, and a `required` one must be sent.
fn mirrors(
    sent: Option<Cow<'_, str>>,
    body: Option<&str>,
    required: bool,
    header: &'static str,
) -> Result<(), HeaderMismatch> {
    match sent {
        Some(value) if body != Some(&*value) => Err(HeaderMismatch::Differs(header)),
        None if required => Err(HeaderMismatch::Missing(header)),
        _ => Ok(()),
    }
}

/// A header value as the client meant it: the UTF-8 inside
/// `=?base64?...?=` (lowercase markers, standard alphabet, padding
/// optional), else the value itself.
fn decoded(value: &str) -> Result<Cow<'_, str>, HeaderMismatch> {
    let Some(encoded) = value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
    else {
        return Ok(Cow::Borrowed(value));
    };
    crate::blind::b64::decode_standard(encoded)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(Cow::Owned)
        .ok_or(HeaderMismatch::Undecodable(NAME_HEADER))
}

#[cfg(test)]
#[path = "headers_tests.rs"]
mod tests;
