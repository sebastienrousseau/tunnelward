// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The frames exchanged before a connector connection turns into HTTP/2.
//!
//! A connector sends one [`Register`]; the gateway answers with one
//! [`Accept`] or [`Reject`]. Field names are the CBOR map keys, so a
//! rename here is a wire change.

use serde::{Deserialize, Serialize};

use crate::code::RejectCode;
use crate::limits::StreamLimits;

/// The protocol version this crate speaks.
pub const PROTOCOL_VERSION: u16 = 1;

/// The TLS ALPN identifier of protocol 1 for a connector connection.
pub const ALPN: &[u8] = b"tw/1";

/// The TLS ALPN identifier of protocol 2: protocol 1, and a connector
/// may list its server's tools in [`McpDescriptor::tools`] (ADR 0019).
/// A gateway that speaks only `tw/1` refuses that field, so a connector
/// sends it only when the gateway chose `tw/2`.
pub const ALPN_V2: &[u8] = b"tw/2";

/// What connectors and gateways offer, newest first: two peers of
/// different releases meet on the newest protocol both speak.
pub const ALPNS: [&[u8]; 2] = [ALPN_V2, ALPN];

/// A connector process's identifier, stable for the life of the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectorId(#[serde(with = "serde_bytes")] pub [u8; 16]);

/// What the MCP server behind a connector says it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpDescriptor {
    /// The server's name, as in its MCP `initialize` result.
    pub name: String,
    /// The server's version, as in its MCP `initialize` result.
    pub version: String,
    /// SHA-256 of the server's tool list, so a change of tools is visible:
    /// SHA-256 of [`tools_digest_input`] over every tool.
    #[serde(with = "serde_bytes")]
    pub tools_digest: [u8; 32],
    /// Each tool's name and digest, in name order, on `tw/2` (ADR 0019).
    /// The gateway checks it against `tools_digest`, then knows the
    /// names a route serves. Empty, and not sent, on `tw/1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolDigest>,
}

/// One tool in [`McpDescriptor::tools`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDigest {
    /// The tool's name, as the server gave it.
    pub name: String,
    /// SHA-256 of the tool's JSON, keys sorted, no whitespace (ADR 0017).
    #[serde(with = "serde_bytes")]
    pub digest: [u8; 32],
}

/// The bytes [`McpDescriptor::tools_digest`] is the SHA-256 of: for each
/// tool in name order, its name's length (big-endian `u32`), its name,
/// and its digest (ADR 0017). `tools` must be in name order.
#[must_use]
pub fn tools_digest_input(tools: &[ToolDigest]) -> Vec<u8> {
    let mut all = Vec::with_capacity(tools.iter().map(|t| 36 + t.name.len()).sum());
    for tool in tools {
        let len = u32::try_from(tool.name.len()).unwrap_or(u32::MAX);
        all.extend_from_slice(&len.to_be_bytes());
        all.extend_from_slice(tool.name.as_bytes());
        all.extend_from_slice(&tool.digest);
    }
    all
}

/// A connector asks to serve routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    /// Protocol version; must be [`PROTOCOL_VERSION`].
    pub version: u16,
    /// The connector process.
    pub connector_id: ConnectorId,
    /// The connector's SPIFFE ID; must match its client certificate.
    pub spiffe_id: String,
    /// Path-prefix routes the connector serves, such as `mcp/payments`;
    /// `*` serves every path not claimed more specifically.
    pub routes: Vec<String>,
    /// Hostnames the routes apply to, such as `mcp.example.org` or
    /// `*.example.org`. Empty means any host.
    pub domains: Vec<String>,
    /// The MCP server behind the connector, when there is one.
    pub mcp: Option<McpDescriptor>,
    /// A passmcp attestation bundle (DSSE envelope), when the route needs one.
    #[serde(with = "serde_bytes")]
    pub attestation: Option<Vec<u8>>,
    /// Most concurrent streams the connector accepts; at least 1.
    pub capacity: u32,
}

/// The gateway admits a connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accept {
    /// Seconds until the registration expires unless renewed; at least 1.
    pub lease_secs: u32,
    /// HTTP/2 limits for this connection.
    pub limits: StreamLimits,
}

/// The gateway refuses a connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reject {
    /// Why, as a stable code.
    pub code: RejectCode,
    /// A human-readable reason; no control characters.
    pub reason: String,
}

/// One frame on a connector connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    /// Sent by the connector.
    Register(Register),
    /// Sent by the gateway on success.
    Accept(Accept),
    /// Sent by the gateway on refusal.
    Reject(Reject),
}
