// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use http::HeaderValue;

fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(*k, HeaderValue::from_static(v));
    }
    h
}

fn cidrs(list: &[&str]) -> Vec<Cidr> {
    list.iter().filter_map(|c| c.parse().ok()).collect()
}

fn peer(s: &str) -> SocketAddr {
    s.parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

#[test]
fn an_untrusted_peer_is_the_client_whatever_it_claims() {
    let h = headers(&[("x-forwarded-for", "1.2.3.4, 5.6.7.8")]);
    let c = ClientAddr::resolve(peer("198.51.100.9:443"), &h, &cidrs(&["10.0.0.0/8"]));
    assert_eq!(c.client, ip("198.51.100.9"));
    assert_eq!(c.declared, vec!["5.6.7.8".to_owned(), "1.2.3.4".to_owned()]);
}

#[test]
fn trusted_proxies_are_walked_back_to_the_first_untrusted_hop() {
    let h = headers(&[("x-forwarded-for", "203.0.113.7, 1.2.3.4, 10.0.0.2")]);
    let c = ClientAddr::resolve(peer("10.0.0.1:443"), &h, &cidrs(&["10.0.0.0/8"]));
    // 10.0.0.1 (peer) and 10.0.0.2 are trusted; 1.2.3.4 is not, so it is
    // the client, and 203.0.113.7 is only claimed.
    assert_eq!(c.client, ip("1.2.3.4"));
    assert_eq!(c.declared, vec!["203.0.113.7".to_owned()]);
}

#[test]
fn forwarded_wins_over_x_forwarded_for_and_parses_ports_and_ipv6() {
    let h = headers(&[
        (
            "forwarded",
            "for=\"[2001:db8::7]:4711\";proto=https, for=10.0.0.3",
        ),
        ("x-forwarded-for", "9.9.9.9"),
    ]);
    let c = ClientAddr::resolve(peer("10.0.0.1:443"), &h, &cidrs(&["10.0.0.0/8"]));
    assert_eq!(c.client, ip("2001:db8::7"));
    assert_eq!(c.declared, Vec::<String>::new());
}

#[test]
fn an_unparseable_hop_stops_the_walk_at_the_last_trusted_address() {
    let h = headers(&[("forwarded", "for=_hidden, for=10.0.0.4")]);
    let c = ClientAddr::resolve(peer("10.0.0.1:443"), &h, &cidrs(&["10.0.0.0/8"]));
    assert_eq!(c.client, ip("10.0.0.4"));
}

#[test]
fn a_trusted_peer_with_no_headers_is_itself_the_client() {
    let c = ClientAddr::resolve(
        peer("[::ffff:10.0.0.1]:443"),
        &HeaderMap::new(),
        &cidrs(&["10.0.0.0/8"]),
    );
    assert_eq!(c.client, ip("10.0.0.1"));
    assert_eq!(c.peer, ip("10.0.0.1"));
}
