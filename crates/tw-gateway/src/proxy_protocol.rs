// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! PROXY protocol v1 and v2 (G12): the client address a load balancer in
//! front of the gateway puts at the start of each connection.
//!
//! [`parse`] works on a buffer and says when it needs more bytes, like the
//! frame codec; [`read`] reads exactly the header from a stream and nothing
//! after it. The ingress applies it only to connections from trusted
//! proxies: from anyone else a PROXY header would be a free spoof.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// v1 headers are at most 107 bytes, CRLF included.
const V1_MAX: usize = 107;
/// The largest v2 address-and-TLV block accepted.
const V2_MAX_LEN: usize = 512;

/// What a complete header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// The client's address.
    Proxied(SocketAddr),
    /// A health check or unknown family: use the socket's own peer address.
    Local,
}

/// The result of [`parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed {
    /// A whole header, and its length in bytes.
    Complete(Header, usize),
    /// At least this many more bytes are needed.
    NeedMore(usize),
}

/// Bytes that are not a PROXY protocol header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyError(&'static str);

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PROXY protocol: {}", self.0)
    }
}

impl std::error::Error for ProxyError {}

/// Parses a PROXY v1 or v2 header at the start of `buf`.
///
/// # Errors
///
/// [`ProxyError`] when `buf` does not start with a valid header.
pub fn parse(buf: &[u8]) -> Result<Parsed, ProxyError> {
    match buf.first() {
        None => Ok(Parsed::NeedMore(1)),
        Some(b'\r') => parse_v2(buf),
        Some(b'P') => parse_v1(buf),
        Some(_) => Err(ProxyError("no header")),
    }
}

fn parse_v2(buf: &[u8]) -> Result<Parsed, ProxyError> {
    let Some(fixed) = buf.get(..16) else {
        let seen = &buf[..buf.len().min(12)];
        if !V2_SIGNATURE.starts_with(seen) {
            return Err(ProxyError("bad v2 signature"));
        }
        return Ok(Parsed::NeedMore(16 - buf.len()));
    };
    if &fixed[..12] != V2_SIGNATURE {
        return Err(ProxyError("bad v2 signature"));
    }
    let (ver_cmd, family) = (fixed[12], fixed[13]);
    let len = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
    if ver_cmd >> 4 != 2 || len > V2_MAX_LEN {
        return Err(ProxyError("bad v2 version or length"));
    }
    let Some(body) = buf.get(16..16 + len) else {
        return Ok(Parsed::NeedMore(16 + len - buf.len()));
    };
    let header = match ver_cmd & 0x0f {
        0 => Header::Local,
        1 => v2_address(family, body)?,
        _ => return Err(ProxyError("bad v2 command")),
    };
    Ok(Parsed::Complete(header, 16 + len))
}

fn v2_address(family: u8, body: &[u8]) -> Result<Header, ProxyError> {
    let short = ProxyError("v2 address block too short");
    match family {
        0x11 => {
            let b = body.get(..12).ok_or(short)?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            Ok(Header::Proxied(SocketAddr::new(
                IpAddr::V4(ip),
                u16::from_be_bytes([b[8], b[9]]),
            )))
        }
        0x21 => {
            let b = body.get(..36).ok_or(short)?;
            let mut octets = [0; 16];
            octets.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(octets);
            Ok(Header::Proxied(SocketAddr::new(
                IpAddr::V6(ip),
                u16::from_be_bytes([b[32], b[33]]),
            )))
        }
        // UNSPEC, UDP and Unix sockets carry no usable client address.
        _ => Ok(Header::Local),
    }
}

fn parse_v1(buf: &[u8]) -> Result<Parsed, ProxyError> {
    let window = &buf[..buf.len().min(V1_MAX)];
    let Some(end) = window.windows(2).position(|w| w == b"\r\n") else {
        if buf.len() >= V1_MAX {
            return Err(ProxyError("v1 header too long"));
        }
        if !(b"PROXY ".starts_with(window) || window.starts_with(b"PROXY ")) {
            return Err(ProxyError("bad v1 header"));
        }
        return Ok(Parsed::NeedMore(1));
    };
    let line =
        std::str::from_utf8(&buf[..end]).map_err(|_| ProxyError("v1 header is not ASCII"))?;
    Ok(Parsed::Complete(v1_line(line)?, end + 2))
}

fn v1_line(line: &str) -> Result<Header, ProxyError> {
    let fields: Vec<&str> = line.split(' ').collect();
    match fields.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(Header::Local),
        ["PROXY", proto @ ("TCP4" | "TCP6"), src, dst, port, dst_port] => {
            v1_tcp(proto, src, dst, port, dst_port)
        }
        _ => Err(ProxyError("bad v1 header")),
    }
}

fn v1_tcp(
    proto: &str,
    src: &str,
    dst: &str,
    port: &str,
    dst_port: &str,
) -> Result<Header, ProxyError> {
    let src: IpAddr = field(src)?;
    let _dst: IpAddr = field(dst)?;
    let port: u16 = field(port)?;
    let _dst_port: u16 = field(dst_port)?;
    if (proto == "TCP4") != src.is_ipv4() {
        return Err(ProxyError("v1 address family does not match"));
    }
    Ok(Header::Proxied(SocketAddr::new(src, port)))
}

fn field<T: core::str::FromStr>(text: &str) -> Result<T, ProxyError> {
    text.parse().map_err(|_| ProxyError("bad v1 field"))
}

/// Reads one header from `r`, and not one byte more.
///
/// # Errors
///
/// [`ProxyError`] when the bytes are not a header or the stream ends first.
pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> Result<Header, ProxyError> {
    let mut buf = Vec::new();
    loop {
        match parse(&buf)? {
            Parsed::Complete(header, _) => return Ok(header),
            Parsed::NeedMore(n) => {
                let have = buf.len();
                buf.resize(have + n, 0);
                r.read_exact(&mut buf[have..])
                    .await
                    .map_err(|_| ProxyError("stream ended in the header"))?;
            }
        }
    }
}

#[cfg(test)]
#[path = "proxy_protocol_tests.rs"]
mod tests;
