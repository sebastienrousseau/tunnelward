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
