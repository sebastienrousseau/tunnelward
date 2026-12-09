// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

fn cidr(s: &str) -> Result<Cidr, CidrError> {
    s.parse()
}

#[test]
fn ipv4_ranges() -> Result<(), CidrError> {
    let ten = cidr("10.0.0.0/8")?;
    assert!(ten.contains(ip("10.1.2.3")));
    assert!(!ten.contains(ip("11.0.0.1")));
    assert!(
        ten.contains(ip("::ffff:10.9.9.9")),
        "IPv4-mapped IPv6 counts"
    );
    assert!(!ten.contains(ip("2001:db8::1")));
    assert!(cidr("192.168.1.7/32")?.contains(ip("192.168.1.7")));
    assert!(!cidr("192.168.1.7/32")?.contains(ip("192.168.1.8")));
    assert!(cidr("0.0.0.0/0")?.contains(ip("8.8.8.8")));
    Ok(())
}

#[test]
fn ipv6_ranges() -> Result<(), CidrError> {
    let doc = cidr("2001:db8::/32")?;
    assert!(doc.contains(ip("2001:db8:1::5")));
    assert!(!doc.contains(ip("2001:db9::5")));
    assert!(!doc.contains(ip("10.0.0.1")));
    assert!(cidr("::/0")?.contains(ip("::1")));
    Ok(())
}

#[test]
fn bad_ranges_are_refused() {
    for bad in [
        "10.0.0.0",
        "10.0.0.0/33",
        "::/129",
        "x/8",
        "10.0.0.0/-1",
        "/8",
        "10.0.0.0/8/9",
    ] {
        assert!(cidr(bad).is_err(), "{bad}");
    }
}
