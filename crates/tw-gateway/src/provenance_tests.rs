// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn request_ids_are_26_crockford_characters_that_sort_by_time() {
    let (a, b) = (request_id(), request_id());
    assert_eq!(a.len(), 26);
    assert!(a.bytes().all(|c| BASE32.contains(&c)), "{a}");
    assert_ne!(a, b);
    std::thread::sleep(std::time::Duration::from_millis(2));
    assert!(request_id()[..10] > a[..10]);
}

#[test]
fn a_trace_continues_the_clients_or_starts_anew() {
    let given = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let t = Trace::of(Some(given));
    assert_eq!(t.trace_id, "0af7651916cd43dd8448eb211c80319c");
    assert_eq!(t.parent_span_id.as_deref(), Some("b7ad6b7169203331"));
    assert!(valid_traceparent(&t.traceparent()) && t.span_id != "b7ad6b7169203331");
    let fresh = Trace::of(None);
    assert_eq!((fresh.trace_id.len(), fresh.span_id.len()), (32, 16));
    assert!(fresh.parent_span_id.is_none() && valid_traceparent(&fresh.traceparent()));
    assert_ne!(Trace::of(None).trace_id, fresh.trace_id);
}

#[test]
fn traceparents_follow_w3c() {
    let good = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    assert!(valid_traceparent(good));
    for bad in [
        "00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01",
        "00-00000000000000000000000000000000-b7ad6b7169203331-01",
        "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
        "ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",
        "00-0af7651916cd43dd8448eb211c8031-b7ad6b7169203331-01",
    ] {
        assert!(!valid_traceparent(bad), "{bad}");
    }
}

#[test]
fn declared_values_are_cut_to_256_bytes() {
    let mut headers = HeaderMap::new();
    let long = "a".repeat(300);
    headers.insert(
        "user-agent",
        long.parse().unwrap_or_else(|_| unreachable!()),
    );
    assert_eq!(declared(&headers, "user-agent").map(|v| v.len()), Some(256));
    assert_eq!(declared(&headers, "absent"), None);
}
