// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn endpoints_are_unix_paths() {
    assert_eq!(
        socket_path("unix:///run/spire/agent.sock"),
        Ok(PathBuf::from("/run/spire/agent.sock"))
    );
    assert_eq!(
        socket_path("unix:/tmp/a.sock"),
        Ok(PathBuf::from("/tmp/a.sock"))
    );
    for bad in [
        "tcp://127.0.0.1:8081",
        "unix:relative.sock",
        "/run/a.sock",
        "",
    ] {
        assert!(
            matches!(socket_path(bad), Err(WorkloadError::Endpoint(_))),
            "{bad}"
        );
    }
}

#[test]
fn concatenated_certificates_are_split_whole() {
    let two = [&[0x30, 2, 1, 2][..], &[0x30, 1, 9]].concat();
    assert_eq!(
        certificates(&two),
        Some(vec![vec![0x30, 2, 1, 2], vec![0x30, 1, 9]])
    );
    assert_eq!(certificates(&[0x30, 5, 1]), None);
}
