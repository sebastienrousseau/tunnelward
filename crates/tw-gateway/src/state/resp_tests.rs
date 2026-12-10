// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

type Res = Result<(), Box<dyn std::error::Error>>;

async fn parse(bytes: &[u8]) -> std::io::Result<Reply> {
    read(&mut tokio::io::BufReader::new(bytes)).await
}

#[test]
fn commands_are_arrays_of_bulk_strings() {
    assert_eq!(
        command(&[b"SET", b"k", b"v"]),
        b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n".to_vec()
    );
    assert_eq!(command(&[b""]), b"*1\r\n$0\r\n\r\n".to_vec());
}

#[tokio::test]
async fn each_reply_type_reads_back() -> Res {
    assert_eq!(parse(b"+OK\r\n").await?, Reply::Simple("OK".into()));
    assert_eq!(parse(b"-ERR no\r\n").await?, Reply::Error("ERR no".into()));
    assert_eq!(parse(b":42\r\n").await?, Reply::Integer(42));
    assert_eq!(parse(b"$-1\r\n").await?, Reply::Bulk(None));
    assert_eq!(
        parse(b"$2\r\nhi\r\n").await?,
        Reply::Bulk(Some(b"hi".to_vec()))
    );
    assert_eq!(
        parse(b"$4\r\na\r\nb\r\n").await?,
        Reply::Bulk(Some(b"a\r\nb".to_vec()))
    );
    Ok(())
}

#[tokio::test]
async fn malformed_replies_are_errors() {
    for bad in [
        &b"OK\r\n"[..],
        b"+OK\n",
        b":x\r\n",
        b"$5\r\nhi\r\n",
        b"$2\r\nhiXX",
        b"*1\r\n:1\r\n",
        b"$99999999\r\n",
        b"",
    ] {
        assert!(parse(bad).await.is_err(), "{bad:?}");
    }
}
