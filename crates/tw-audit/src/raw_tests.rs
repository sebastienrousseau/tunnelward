// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn pruning_drops_old_lines_only() {
    let dir = std::env::temp_dir().join(format!("tw-raw-{}", crate::now_ms()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("audit.jsonl.raw");
    let raw = Raw {
        client: "192.0.2.1".into(),
        client_cert: None,
    };
    let text = [line(0, 100, &raw).unwrap(), line(1, 300, &raw).unwrap()].join("\n");
    std::fs::write(&file, text + "\n").unwrap();
    assert_eq!(prune(&file, 200).unwrap(), 1);
    let left = std::fs::read_to_string(&file).unwrap();
    assert!(left.contains("\"seq\":1") && !left.contains("\"seq\":0"));
    assert_eq!(prune(&file, 200).unwrap(), 0);
    assert_eq!(prune(&dir.join("absent"), 200).unwrap(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn an_unreadable_raw_file_is_an_error_not_a_missing_one() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("tw-raw-locked-{}", crate::now_ms()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("audit.jsonl.raw");
    std::fs::write(&file, b"").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    let pruned = prune(&file, 0);
    assert_eq!(prune(&dir.join("absent.raw"), 0).unwrap(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        pruned.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
}
