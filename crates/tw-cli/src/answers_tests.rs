// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tw-answers-{name}-{}-{}",
        std::process::id(),
        tunnelward_audit::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn keygen_writes_a_key_the_section_signs_with() {
    let dir = dir("keygen");
    let out = dir.join("answers.key");
    let out = out.to_str().unwrap();
    assert!(command(&args(&["keygen", "--out", out])).is_ok());
    assert!(
        command(&args(&["keygen", "--out", out])).is_err(),
        "never over a key"
    );
    let mut problems = Problems::new();
    let section: Section = toml::from_str("key = \"answers.key\"\nmax_bytes = 4096\n").unwrap();
    let signer = check(&dir, Some(&section), &mut problems).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    let public = crate::audit::public_keys(&[dir.join("answers.key.pub")]).unwrap();
    assert_eq!(signer.key_id(), answer::key_id(&public[0]));
    assert_eq!(signer.max_bytes(), 4096);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_section_without_a_usable_key_or_limit_says_why() {
    let dir = dir("section");
    let mut problems = Problems::new();
    let missing: Section = toml::from_str("key = \"none.key\"\n").unwrap();
    assert!(check(&dir, Some(&missing), &mut problems).is_none());
    assert!(problems[0].starts_with("[answers] key:"), "{problems:?}");
    crate::providers::keygen(&dir.join("answers.key")).unwrap();
    let zero: Section = toml::from_str("key = \"answers.key\"\nmax_bytes = 0\n").unwrap();
    assert!(check(&dir, Some(&zero), &mut problems).is_none());
    assert_eq!(problems[1], "[answers] max_bytes: at least 1");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_checks_a_token_against_both_bodies() {
    let dir = dir("verify");
    let key = dir.join("answers.key");
    crate::providers::keygen(&key).unwrap();
    let (request, body) = (dir.join("request.json"), dir.join("answer.json"));
    std::fs::write(&request, br#"{"method":"tools/call"}"#).unwrap();
    std::fs::write(&body, br#"{"result":{}}"#).unwrap();
    let said = answer::Answer::new(
        Some("r1".into()),
        br#"{"method":"tools/call"}"#,
        br#"{"result":{}}"#,
        200,
    );
    let token = answer::sign(&crate::audit::signing_key(&key).unwrap(), &said).unwrap();
    let public = dir.join("answers.key.pub");
    let shown = verify(&public, &request, &body, &token).unwrap();
    assert!(shown.contains("\"request_id\": \"r1\""), "{shown}");
    let p = |path: &Path| path.to_str().unwrap().to_owned();
    let mut call = args(&["verify", "--key"]);
    call.extend([
        p(&public),
        "--request".into(),
        p(&request),
        "--answer".into(),
        p(&body),
        token.clone(),
    ]);
    assert!(command(&call).is_ok());
    std::fs::write(&body, br#"{"result":{"x":1}}"#).unwrap();
    let refused = verify(&public, &request, &body, &token).unwrap_err();
    assert_eq!(refused, "the answer is not the one the connector sent");
    assert!(command(&call).is_err());
    assert!(
        command(&args(&["verify", "--key", "k", token.as_str()])).is_err(),
        "bodies are required"
    );
    assert!(command(&args(&["sign"])).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
