// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The Redis serialization protocol (RESP2), as far as the shared store
//! needs it: commands out as arrays of bulk strings, and simple strings,
//! errors, integers and bulk strings back.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Largest bulk string read back: an idempotent answer plus a margin.
pub(crate) const MAX_BULK: usize = 4 * 1024 * 1024;

/// One reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reply {
    /// `+OK` and the like.
    Simple(String),
    /// `-ERR ...`: the server refused the command.
    Error(String),
    /// `:<n>`.
    Integer(i64),
    /// `$<len>`, or `None` for the null bulk string `$-1`.
    Bulk(Option<Vec<u8>>),
}

/// `parts` as a RESP command: an array of bulk strings.
pub(crate) fn command(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", parts.len()).into_bytes();
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// One line without its CRLF, at most 512 bytes.
async fn line<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<String> {
    let mut buf = Vec::new();
    let mut limited = (&mut *reader).take(512);
    limited.read_until(b'\n', &mut buf).await?;
    let text = buf
        .strip_suffix(b"\r\n")
        .ok_or_else(|| invalid("a reply line without CRLF"))?;
    String::from_utf8(text.to_vec()).map_err(|_| invalid("a reply line that is not UTF-8"))
}

fn invalid(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned())
}

/// Reads one reply. Arrays and RESP3 types are refused: no command the
/// store sends returns one.
pub(crate) async fn read<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<Reply> {
    let text = line(reader).await?;
    let (kind, rest) = text
        .split_at_checked(1)
        .ok_or_else(|| invalid("an empty reply"))?;
    match kind {
        "+" => Ok(Reply::Simple(rest.to_owned())),
        "-" => Ok(Reply::Error(rest.to_owned())),
        ":" => rest
            .parse()
            .map(Reply::Integer)
            .map_err(|_| invalid("an integer reply that does not parse")),
        "$" => bulk(reader, rest).await,
        _ => Err(invalid("a reply type the store does not use")),
    }
}

async fn bulk<R: AsyncBufRead + Unpin>(reader: &mut R, len: &str) -> std::io::Result<Reply> {
    if len == "-1" {
        return Ok(Reply::Bulk(None));
    }
    let len: usize = len
        .parse()
        .map_err(|_| invalid("a bulk length that does not parse"))?;
    if len > MAX_BULK {
        return Err(invalid("a bulk reply over the limit"));
    }
    let mut data = vec![0; len + 2];
    reader.read_exact(&mut data).await?;
    if data.split_off(len) != b"\r\n" {
        return Err(invalid("a bulk reply without CRLF"));
    }
    Ok(Reply::Bulk(Some(data)))
}

#[cfg(test)]
#[path = "resp_tests.rs"]
mod tests;
