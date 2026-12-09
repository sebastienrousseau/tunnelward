// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

fn limiter(per_second: f64, burst: u32, max_clients: usize) -> Limiter {
    Limiter::new(RateLimit {
        per_second,
        burst,
        max_clients,
        gateways: 1,
    })
}

#[test]
fn a_burst_passes_then_the_rate_applies() {
    let l = limiter(2.0, 3, 10);
    let t = Instant::now();
    for _ in 0..3 {
        assert_eq!(l.check(ip(1), t), Ok(()));
    }
    let wait = l.check(ip(1), t).err().unwrap_or_default();
    assert!(
        wait > Duration::from_millis(400) && wait <= Duration::from_millis(500),
        "{wait:?}"
    );
    assert_eq!(
        l.check(ip(1), t + Duration::from_millis(500)),
        Ok(()),
        "one token after 0.5 s at 2/s"
    );
    assert!(l.check(ip(1), t + Duration::from_millis(500)).is_err());
}

#[test]
fn clients_have_separate_buckets() {
    let l = limiter(1.0, 1, 10);
    let t = Instant::now();
    assert_eq!(l.check(ip(1), t), Ok(()));
    assert!(l.check(ip(1), t).is_err());
    assert_eq!(l.check(ip(2), t), Ok(()));
}

#[test]
fn a_full_table_drops_refilled_buckets_then_fails_open() {
    let l = limiter(1.0, 1, 2);
    let t = Instant::now();
    assert_eq!(l.check(ip(1), t), Ok(()));
    assert_eq!(l.check(ip(2), t), Ok(()));
    // Both buckets are empty, so nothing can be pruned: ip(3) is let through untracked.
    assert_eq!(l.check(ip(3), t), Ok(()));
    assert_eq!(l.check(ip(3), t), Ok(()), "untracked, so never limited");
    // A second later both buckets have refilled and are pruned; ip(3) is tracked now.
    let later = t + Duration::from_secs(1);
    assert_eq!(l.check(ip(3), later), Ok(()));
    assert!(l.check(ip(3), later).is_err());
}

#[test]
fn a_zero_rate_turns_limiting_off() {
    let l = limiter(0.0, 0, 0);
    for _ in 0..100 {
        assert_eq!(l.check(ip(1), Instant::now()), Ok(()));
    }
}

/// A store other gateways see: an [`InMemory`] that says it is shared,
/// or one that always fails.
#[derive(Debug)]
struct Shared(Option<crate::InMemory>);

impl SharedState for Shared {
    fn first_use<'a>(&'a self, _: &'a str, _: Duration) -> crate::StateFuture<'a, bool> {
        Box::pin(std::future::ready(Ok(true)))
    }
    fn claim<'a>(&'a self, _: &'a str, _: Duration) -> crate::StateFuture<'a, crate::Claim> {
        Box::pin(std::future::ready(Ok(crate::Claim::First)))
    }
    fn complete<'a>(
        &'a self,
        _: &'a str,
        _: bytes::Bytes,
        _: Duration,
    ) -> crate::StateFuture<'a, ()> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn release<'a>(&'a self, _: &'a str) -> crate::StateFuture<'a, ()> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn count<'a>(&'a self, key: &'a str, ttl: Duration) -> crate::StateFuture<'a, u64> {
        match &self.0 {
            Some(inner) => inner.count(key, ttl),
            None => Box::pin(std::future::ready(Err(crate::StateError("down".into())))),
        }
    }
}

fn shared_limit(gateways: u32) -> IngressLimit {
    IngressLimit::new(RateLimit {
        per_second: 1.0,
        burst: 4,
        max_clients: 10,
        gateways,
    })
}

#[tokio::test]
async fn gateways_sharing_a_store_share_one_limit() {
    let store = Shared(Some(crate::InMemory::default()));
    let (a, b) = (shared_limit(2), shared_limit(2));
    let now = Instant::now();
    for limit in [&a, &b, &a, &b] {
        assert_eq!(limit.check(&store, ip(1), now).await, Ok(()));
    }
    assert!(
        a.check(&store, ip(1), now).await.is_err(),
        "the fifth, at either"
    );
    assert!(b.check(&store, ip(1), now).await.is_err());
    assert_eq!(a.check(&store, ip(2), now).await, Ok(()), "per address");
}

#[tokio::test]
async fn a_failed_store_falls_back_to_this_gateways_share() {
    let down = Shared(None);
    let limit = shared_limit(2);
    let now = Instant::now();
    assert_eq!(limit.check(&down, ip(1), now).await, Ok(()));
    assert_eq!(limit.check(&down, ip(1), now).await, Ok(()));
    assert!(limit.check(&down, ip(1), now).await.is_err(), "half of 4");
}

#[tokio::test]
async fn client_and_address_limits_count_apart_in_one_store() {
    let store = Shared(Some(crate::InMemory::default()));
    let config = RateLimit {
        per_second: 1.0,
        burst: 1,
        max_clients: 10,
        gateways: 1,
    };
    let addresses = IngressLimit::new(config);
    let clients = IngressLimit::<String>::keyed(config, "client:");
    let now = Instant::now();
    assert_eq!(addresses.check(&store, ip(1), now).await, Ok(()));
    assert_eq!(
        clients.check(&store, ip(1).to_string(), now).await,
        Ok(()),
        "a client named like an address has its own count"
    );
    assert!(clients.check(&store, ip(1).to_string(), now).await.is_err());
}

#[tokio::test]
async fn an_unshared_store_keeps_the_exact_local_bucket() {
    let local = crate::InMemory::default();
    let limit = shared_limit(2);
    let now = Instant::now();
    for _ in 0..4 {
        assert_eq!(limit.check(&local, ip(1), now).await, Ok(()));
    }
    assert!(limit.check(&local, ip(1), now).await.is_err());
}
