// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::InMemory;

#[tokio::test]
async fn a_value_reads_back_and_a_missing_one_leaves_no_trace() {
    let state = InMemory::default();
    let ttl = Duration::from_secs(60);
    let login = Login {
        id: "a".into(),
        verifier: "v".into(),
        nonce: "n".into(),
    };
    put(&state, "approval-login:s", &login, ttl).await.unwrap();
    let back: Login = get(&state, "approval-login:s", ttl).await.unwrap().unwrap();
    assert_eq!((back.id, back.nonce), ("a".to_owned(), "n".to_owned()));
    assert!(
        get::<Login>(&state, "approval-login:x", ttl)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        first(&state, "approval-login:x", ttl).await.unwrap(),
        "read left nothing"
    );
    assert!(!first(&state, "approval-login:x", ttl).await.unwrap());
}
