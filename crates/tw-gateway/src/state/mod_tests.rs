// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn later(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

#[tokio::test]
async fn a_key_is_first_used_once_until_it_expires() -> Result<(), StateError> {
    let state = InMemory::default();
    assert!(state.first_use("nonce:a", later(60)).await?);
    assert!(!state.first_use("nonce:a", later(60)).await?);
    assert!(state.first_use("nonce:b", later(60)).await?);
    let past = Duration::ZERO;
    assert!(state.first_use("nonce:c", past).await?);
    assert!(
        state.first_use("nonce:c", later(60)).await?,
        "expired keys count as new"
    );
    Ok(())
}

#[tokio::test]
async fn an_idempotency_key_runs_once_and_replays_its_answer() -> Result<(), StateError> {
    let state = InMemory::default();
    assert_eq!(state.claim("idem:k", later(60)).await?, Claim::First);
    assert_eq!(state.claim("idem:k", later(60)).await?, Claim::Pending);
    state
        .complete("idem:k", Bytes::from_static(b"ok"), later(60))
        .await?;
    assert_eq!(
        state.claim("idem:k", later(60)).await?,
        Claim::Done(Bytes::from_static(b"ok"))
    );
    assert_eq!(state.claim("idem:r", later(60)).await?, Claim::First);
    state.release("idem:r").await?;
    assert_eq!(
        state.claim("idem:r", later(60)).await?,
        Claim::First,
        "released"
    );
    Ok(())
}

#[tokio::test]
async fn counters_count_up_from_one() -> Result<(), StateError> {
    let state = InMemory::default();
    assert_eq!(state.count("rate:x", later(60)).await?, 1);
    assert_eq!(state.count("rate:x", later(60)).await?, 2);
    assert_eq!(state.count("rate:y", later(60)).await?, 1);
    Ok(())
}

#[tokio::test]
async fn a_full_store_drops_expired_keys_then_refuses() -> Result<(), StateError> {
    let state = InMemory::with_capacity(2);
    let past = Duration::ZERO;
    assert!(state.first_use("a", past).await?);
    assert!(state.first_use("b", later(60)).await?);
    assert!(
        state.first_use("c", later(60)).await?,
        "the expired key made room"
    );
    assert!(state.first_use("d", later(60)).await.is_err(), "full");
    assert!(
        !state.first_use("b", later(60)).await?,
        "known keys still answer"
    );
    Ok(())
}
