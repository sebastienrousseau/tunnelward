// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use std::time::Instant;

use super::*;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn dir(name: &str) -> Res<PathBuf> {
    let dir = std::env::temp_dir().join(format!("tw-cli-credential-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn part(text: &str) -> Res<CredentialPart> {
    Ok(toml::from_str(text)?)
}

/// What the credential sets on a request now.
fn set(credential: &Credential) -> String {
    let mut headers = hyper::http::HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer agents-copy"),
    );
    credential.set(&mut headers);
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned()
}

#[test]
fn a_credential_names_one_source_and_a_valid_header() -> Res<()> {
    let base = Path::new("/etc/tunnelward");
    let source = check(base, &part("file = \"token\"")?)?;
    assert_eq!(source.header, "authorization");
    assert_eq!(source.every, Duration::from_secs(60));
    assert!(matches!(source.from, From::File(ref p) if p == Path::new("/etc/tunnelward/token")));
    for (bad, why) in [
        (
            "prefix = \"Bearer \"",
            "give file or [target.credential.vault], not both",
        ),
        (
            "file = \"t\"\n[vault]\naddr = \"https://v\"\npath = \"p\"\nfield = \"f\"",
            "not both",
        ),
        ("file = \"t\"\nheader = \"bad header\"", "not a header name"),
        (
            "file = \"t\"\nrefresh_secs = 0",
            "refresh_secs: give at least 1",
        ),
        (
            "[vault]\naddr = \"http://v:8200\"\npath = \"p\"\nfield = \"f\"",
            "give an https:// URL",
        ),
    ] {
        let error = check(base, &part(bad)?).err().unwrap_or_default();
        assert!(error.contains(why), "{bad:?}: {error}");
    }
    Ok(())
}

#[test]
fn a_vault_secret_is_read_from_its_kv_v2_path() -> Res<()> {
    // Its own CA, so the test does not depend on the host's bundle.
    let dir = dir("kv")?;
    std::fs::write(
        dir.join("ca.pem"),
        tunnelward_testpki::pem("CERTIFICATE", tunnelward_testpki::CA),
    )?;
    let text = "[vault]\naddr = \"https://vault.example:8200/\"\npath = \"/payments/api\"\n\
                field = \"token\"\nca = \"ca.pem\"";
    let source = check(&dir, &part(text)?)?;
    let From::Vault(secret) = source.from else {
        return Err("not Vault".into());
    };
    assert_eq!(
        secret.url,
        "https://vault.example:8200/v1/secret/data/payments/api"
    );
    let answer = br#"{"data":{"data":{"token":"s3cr3t"},"metadata":{"version":2}}}"#;
    assert_eq!(field(answer, "token")?, "s3cr3t");
    for (answer, why) in [
        (
            &br#"{"data":{"data":{"other":"s3cr3t"}}}"#[..],
            "no string field \"token\"",
        ),
        (&b"not json"[..], "not JSON"),
    ] {
        let error = field(answer, "token").err().unwrap_or_default();
        assert!(error.contains(why) && !error.contains("s3cr3t"), "{error}");
    }
    Ok(())
}

#[tokio::test]
async fn the_value_is_read_with_its_prefix_and_never_shown() -> Res<()> {
    let dir = dir("read")?;
    let token = dir.join("token");
    std::fs::write(&token, "first-secret\n")?;
    let source = check(&dir, &part("file = \"token\"\nprefix = \"Bearer \"")?)?;
    assert_eq!(read(&source).await?, "Bearer first-secret");
    std::fs::write(&token, "bad\nsecret")?;
    let error = read(&source).await.err().unwrap_or_default();
    assert!(
        error.contains("not a valid header value") && !error.contains("secret"),
        "{error}"
    );
    std::fs::remove_file(&token)?;
    assert!(start(source).await.is_err(), "no first value, no connector");
    Ok(std::fs::remove_dir_all(dir)?)
}

/// What the credential sets once it is `want`, or after 5 s.
async fn once(credential: &Credential, want: &str) -> String {
    let started = Instant::now();
    while set(credential) != want && started.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    set(credential)
}

#[tokio::test]
async fn the_value_is_refreshed_and_the_last_kept_when_a_read_fails() -> Res<()> {
    let dir = dir("refresh")?;
    let token = dir.join("token");
    std::fs::write(&token, "first-secret")?;
    let source = check(&dir, &part("file = \"token\"\nrefresh_secs = 1")?)?;
    let credential = start(source).await?;
    assert_eq!(
        set(&credential),
        "first-secret",
        "the agent's copy replaced"
    );
    std::fs::write(&token, "second-secret")?;
    assert_eq!(once(&credential, "second-secret").await, "second-secret");
    std::fs::remove_file(&token)?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        set(&credential),
        "second-secret",
        "the last good value kept"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}

/// Writes `token` to the live server's `secret/payments/api`.
async fn write_secret(addr: &str, ca: &str, token: &str) -> Res<()> {
    let roots = crate::agents::system_roots(Some(PathBuf::from(ca)))?;
    let url = format!("{addr}/v1/secret/data/payments/api");
    let body = serde_json::json!({ "data": { "token": token } })
        .to_string()
        .into_bytes();
    let header = [("x-vault-token", crate::vault::token(None)?)];
    tunnelward_gateway::https_post_with(&url, body, &header, roots, LIMIT).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao dev server: scripts/identity-e2e.sh"]
async fn a_vault_secret_is_read_and_rotated_live() -> Res<()> {
    let addr = std::env::var("TW_VAULT_ADDR")?;
    let ca = std::env::var("TW_VAULT_CA")?;
    let text = format!(
        "prefix = \"Bearer \"\nrefresh_secs = 1\n[vault]\naddr = \"{addr}\"\n\
         path = \"payments/api\"\nfield = \"token\"\nca = \"{ca}\""
    );
    let source = check(Path::new("."), &part(&text)?)?;
    let credential = start(source).await?;
    assert_eq!(set(&credential), "Bearer from-vault");
    write_secret(&addr, &ca, "rotated-in-vault").await?;
    assert_eq!(
        once(&credential, "Bearer rotated-in-vault").await,
        "Bearer rotated-in-vault"
    );
    let missing = text.replace("field = \"token\"", "field = \"other\"");
    let error = read(&check(Path::new("."), &part(&missing)?)?)
        .await
        .err()
        .unwrap_or_default();
    assert!(error.contains("no string field \"other\""), "{error}");
    Ok(())
}

#[tokio::test]
async fn a_vault_secret_is_fetched_with_its_token_and_namespace() -> Res<()> {
    use crate::operator::fake_api::{FakeApi, listen};
    let api = Arc::new(FakeApi::default());
    let path = "/v1/secret/data/payments/api";
    api.put(
        path,
        serde_json::json!({"data": {"data": {"token": "s3cr3t"}}}),
    );
    let (addr, dir) = listen(api.clone()).await;
    let text = format!(
        "prefix = \"Bearer \"\n[vault]\naddr = \"{addr}\"\npath = \"payments/api\"\n\
         field = \"token\"\nca = \"ca.crt\"\ntoken_file = \"token\"\nnamespace = \"team\""
    );
    let source = check(&dir, &part(&text)?)?;
    assert_eq!(read(&source).await?, "Bearer s3cr3t");
    assert_eq!(api.seen(), [format!("GET {path}")]);
    assert_eq!(api.header("x-vault-token"), ["t0ken"]);
    assert_eq!(api.header("x-vault-namespace"), ["team"]);
    api.refuse(
        "/payments/",
        hyper::StatusCode::FORBIDDEN,
        "{\"errors\":[]}",
    );
    let error = read(&source).await.err().unwrap_or_default();
    assert!(
        error.starts_with("Vault: ") && !error.contains("s3cr3t"),
        "{error}"
    );
    let missing = text.replace("ca = \"ca.crt\"", "ca = \"missing.pem\"");
    let error = check(&dir, &part(&missing)?).err().unwrap_or_default();
    assert!(
        error.starts_with("[target.credential.vault] ca: "),
        "{error}"
    );
    Ok(())
}
