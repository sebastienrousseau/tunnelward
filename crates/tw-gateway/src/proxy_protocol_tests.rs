// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn v2(cmd: u8, family: u8, body: &[u8]) -> Vec<u8> {
    let mut out = V2_SIGNATURE.to_vec();
    out.extend_from_slice(&[0x20 | cmd, family]);
    out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn addr(s: &str) -> SocketAddr {
    s.parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
}

#[test]
fn v1_tcp4_tcp6_and_unknown() {
    let line = b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nGET";
    assert_eq!(
        parse(line),
        Ok(Parsed::Complete(
            Header::Proxied(addr("203.0.113.7:51234")),
            43
        ))
    );
    let six = b"PROXY TCP6 2001:db8::7 2001:db8::1 1 2\r\n";
    assert_eq!(
        parse(six),
        Ok(Parsed::Complete(
            Header::Proxied(addr("[2001:db8::7]:1")),
            six.len()
        ))
    );
    assert_eq!(
        parse(b"PROXY UNKNOWN\r\n"),
        Ok(Parsed::Complete(Header::Local, 15))
    );
}

#[test]
fn v1_rejects_malformed_lines() {
    for bad in [
        &b"PROXY TCP4 1.2.3.4 5.6.7.8 1\r\n"[..],
        b"PROXY TCP4 2001:db8::1 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 3\r\n",
        b"PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 99999 2\r\n",
        b"PROXX TCP4\r\n",
        b"GET / HTTP/1.1\r\n",
    ] {
        assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
    assert!(parse(&[b'P'; 200]).is_err(), "too long without CRLF");
}

#[test]
fn v2_ipv4_ipv6_local_and_tlvs() {
    let mut b4 = vec![203, 0, 113, 7, 10, 0, 0, 1];
    b4.extend_from_slice(&51234_u16.to_be_bytes());
    b4.extend_from_slice(&443_u16.to_be_bytes());
    b4.extend_from_slice(&[0x01, 0x00, 0x02, b'h', b'2']); // an ALPN TLV, ignored
    let h = v2(1, 0x11, &b4);
    assert_eq!(
        parse(&h),
        Ok(Parsed::Complete(
            Header::Proxied(addr("203.0.113.7:51234")),
            h.len()
        ))
    );

    let mut b6 = [0_u8; 36];
    b6[..16].copy_from_slice(
        &"2001:db8::7"
            .parse::<Ipv6Addr>()
            .map(|i| i.octets())
            .unwrap_or_default(),
    );
    b6[32..34].copy_from_slice(&8080_u16.to_be_bytes());
    let h = v2(1, 0x21, &b6);
    assert_eq!(
        parse(&h),
        Ok(Parsed::Complete(
            Header::Proxied(addr("[2001:db8::7]:8080")),
            h.len()
        ))
    );

    assert_eq!(
        parse(&v2(0, 0x11, &b4)),
        Ok(Parsed::Complete(Header::Local, 16 + b4.len()))
    );
}

#[test]
fn v2_rejects_bad_signatures_versions_lengths_and_short_blocks() {
    let mut bad_sig = v2(1, 0x11, &[0; 12]);
    bad_sig[5] = b'x';
    assert!(parse(&bad_sig).is_err());
    let mut v1_marked = v2(1, 0x11, &[0; 12]);
    v1_marked[12] = 0x11;
    assert!(parse(&v1_marked).is_err());
    assert!(
        parse(&v2(1, 0x11, &[0; 4])).is_err(),
        "IPv4 block too short"
    );
    let mut huge = V2_SIGNATURE.to_vec();
    huge.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);
    assert!(
        parse(&huge).is_err(),
        "length over the limit fails before reading it"
    );
}

#[test]
fn partial_input_asks_for_more() {
    let h = v2(1, 0x11, &[0; 12]);
    for cut in 1..h.len() {
        assert!(
            matches!(parse(&h[..cut]), Ok(Parsed::NeedMore(_))),
            "cut at {cut}"
        );
    }
    assert!(matches!(parse(b"PROXY TCP4 1.2"), Ok(Parsed::NeedMore(1))));
}

#[tokio::test]
async fn read_stops_exactly_at_the_end_of_the_header() -> Result<(), Box<dyn std::error::Error>> {
    let mut data: &[u8] = b"PROXY TCP4 203.0.113.7 10.0.0.1 1 2\r\nGET / HTTP/1.1\r\n";
    assert_eq!(
        read(&mut data).await?,
        Header::Proxied(addr("203.0.113.7:1"))
    );
    assert_eq!(data, b"GET / HTTP/1.1\r\n");
    Ok(())
}
