// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Who the client is (FR-11, G12).
//!
//! The socket's peer address is the only fact the gateway observes itself.
//! `Forwarded` and `X-Forwarded-For` are believed only as far back as the
//! hops that are trusted proxies: walking from the peer towards the client,
//! the first address outside the trusted ranges is the client. Everything
//! further back is what someone claimed, and is recorded as such.

use std::net::{IpAddr, SocketAddr};

use http::HeaderMap;
use http::header::FORWARDED;

use crate::Cidr;

/// What the gateway knows about a request's origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAddr {
    /// The address the gateway's socket saw (after PROXY protocol, if any).
    pub peer: IpAddr,
    /// The client: the peer, or the first untrusted hop behind trusted proxies.
    pub client: IpAddr,
    /// Addresses claimed beyond the trust boundary, nearest first. Declared
    /// only: never used as the client.
    pub declared: Vec<String>,
}

impl ClientAddr {
    /// Resolves the client from `peer`, the request's forwarding headers,
    /// and the ranges whose addresses are trusted proxies.
    #[must_use]
    pub fn resolve(peer: SocketAddr, headers: &HeaderMap, trusted: &[Cidr]) -> Self {
        let peer = peer.ip().to_canonical();
        let is_trusted = |ip: IpAddr| trusted.iter().any(|range| range.contains(ip));
        // Hops in the order they were added: client first, nearest proxy last.
        let hops = forwarded_hops(headers);
        let mut client = peer;
        let mut rest = hops.iter().rev();
        while is_trusted(client) {
            let Some(hop) = rest.next() else { break };
            match parse_ip(hop) {
                Some(ip) => client = ip,
                None => break,
            }
        }
        let declared = if client == peer && !is_trusted(peer) {
            hops.iter().rev().cloned().collect()
        } else {
            rest.cloned().collect()
        };
        Self {
            peer,
            client,
            declared,
        }
    }
}

/// The `for` addresses of `Forwarded`, or else `X-Forwarded-For`, in order.
fn forwarded_hops(headers: &HeaderMap) -> Vec<String> {
    let forwarded = header_list(headers, FORWARDED.as_str())
        .filter_map(|e| for_value(&e))
        .collect::<Vec<_>>();
    if forwarded.is_empty() {
        header_list(headers, "x-forwarded-for")
            .filter(|hop| !hop.is_empty())
            .collect()
    } else {
        forwarded
    }
}

/// Every comma-separated element of every `name` header, trimmed.
fn header_list<'a>(headers: &'a HeaderMap, name: &str) -> impl Iterator<Item = String> + 'a {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|element| element.trim().to_owned())
}

/// The `for=` value of one `Forwarded` element, unquoted.
fn for_value(element: &str) -> Option<String> {
    element.split(';').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("for")
            .then(|| value.trim().trim_matches('"').to_owned())
    })
}

/// An address from a forwarding header: `1.2.3.4`, `1.2.3.4:80`,
/// `[2001:db8::1]`, `[2001:db8::1]:80` or `2001:db8::1`. Obfuscated
/// identifiers (`_hidden`, `unknown`) are not addresses.
fn parse_ip(hop: &str) -> Option<IpAddr> {
    if let Ok(ip) = hop.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Ok(sock) = hop.parse::<SocketAddr>() {
        return Some(sock.ip().to_canonical());
    }
    let inner = hop.strip_prefix('[')?.split(']').next()?;
    inner.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

#[cfg(test)]
#[path = "client_addr_tests.rs"]
mod tests;
