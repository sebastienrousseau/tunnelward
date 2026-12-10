// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn keygen_writes_a_key_the_section_loads_and_never_overwrites() {
    let dir = std::env::temp_dir().join(format!(
        "tw-blind-{}-{}",
        std::process::id(),
        tunnelward_audit::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let public = keygen(&dir.join("blind.key")).unwrap();
    let text = std::fs::read_to_string(&public).unwrap();
    assert_eq!(
        tunnelward_audit::b64::decode(text.trim()).unwrap().len(),
        1216
    );
    assert!(keygen(&dir.join("blind.key")).is_err());
    let mut problems = Problems::new();
    let section: Section =
        toml::from_str("experimental = true\nkey = \"blind.key\"\nrequire = true\n").unwrap();
    let blind = check(&dir, &section, &mut problems).unwrap();
    assert!(problems.is_empty() && blind.require);
    assert_eq!(
        tunnelward_audit::b64::encode(blind.key.public_key()),
        text.trim()
    );
    let off: Section = toml::from_str("key = \"blind.key\"\n").unwrap();
    assert!(check(&dir, &off, &mut problems).is_none());
    assert!(problems[0].contains("experimental"), "{problems:?}");
    std::fs::remove_dir_all(dir).unwrap();
}
