// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

const ID: &str = "spiffe://example.org/connector";

fn store(name: &str) -> Tokens {
    let dir = std::env::temp_dir().join(format!("tw-tokens-{name}-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir);
    Tokens::new(dir)
}

#[test]
fn a_token_works_once_and_enrols_its_identity() -> std::io::Result<()> {
    let tokens = store("once");
    let now = SystemTime::now();
    let token = tokens.issue(ID, Duration::from_secs(60), now)?;
    assert!(!tokens.is_enrolled(ID));
    assert_eq!(tokens.redeem(&token, now), Ok(ID.to_owned()));
    assert!(tokens.is_enrolled(ID));
    assert_eq!(tokens.redeem(&token, now), Err(TokenError::Unknown));
    assert!(tokens.revoke(ID)?);
    assert!(!tokens.is_enrolled(ID));
    assert!(!tokens.revoke(ID)?);
    Ok(())
}

#[test]
fn an_expired_token_is_refused_and_removed() -> std::io::Result<()> {
    let tokens = store("expired");
    let now = SystemTime::now();
    let token = tokens.issue(ID, Duration::from_secs(60), now)?;
    let later = now + Duration::from_secs(61);
    assert_eq!(tokens.redeem(&token, later), Err(TokenError::Expired));
    assert_eq!(tokens.redeem(&token, now), Err(TokenError::Unknown));
    assert!(!tokens.is_enrolled(ID));
    Ok(())
}

#[test]
fn the_store_holds_no_token() -> std::io::Result<()> {
    let tokens = store("hashed");
    let token = tokens.issue(ID, Duration::from_secs(60), SystemTime::now())?;
    for entry in std::fs::read_dir(tokens.dir.join("tokens"))? {
        let entry = entry?;
        let text = std::fs::read_to_string(entry.path())?;
        let secret = &token[TOKEN_PREFIX.len()..];
        assert!(!text.contains(secret));
        assert!(!entry.file_name().to_string_lossy().contains(secret));
    }
    Ok(())
}

#[test]
fn only_spiffe_ids_get_tokens_and_only_tokens_are_looked_up() {
    let tokens = store("shape");
    assert!(
        tokens
            .issue("https://x", Duration::from_secs(1), SystemTime::now())
            .is_err()
    );
    assert_eq!(
        tokens.redeem("not-a-token", SystemTime::now()),
        Err(TokenError::Unknown)
    );
}
