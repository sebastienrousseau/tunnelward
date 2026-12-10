// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use tokio::io::{AsyncReadExt, duplex};

#[tokio::test]
async fn a_pending_read_fails_as_soon_as_the_switch_is_used() -> io::Result<()> {
    let (a, _b) = duplex(64);
    let (mut stream, switch) = Killable::new(a);
    let reader = tokio::spawn(async move {
        let mut buf = [0; 8];
        stream.read(&mut buf).await
    });
    tokio::task::yield_now().await;
    switch.kill();
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), reader).await;
    let err = read
        .map_err(|_| io::Error::other("read did not wake"))?
        .map_err(io::Error::other)?;
    assert_eq!(
        err.map_err(|e| e.kind()),
        Err(io::ErrorKind::ConnectionReset)
    );
    Ok(())
}
