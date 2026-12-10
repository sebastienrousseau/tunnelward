// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn vault() -> Vault {
    Vault {
        addr: "https://vault.example:8200".into(),
        mount: "pki".into(),
        role: "connector".into(),
        token_file: None,
        namespace: None,
        ttl: Some("1h".into()),
    }
}

#[test]
fn the_request_names_the_spiffe_id_and_carries_a_pem_csr() -> Result<(), Box<dyn std::error::Error>>
{
    let csr = enrol::request(&enrol::new_key()?)?;
    let body: serde_json::Value =
        serde_json::from_slice(&body(&vault(), &csr, "spiffe://example.org/c")?)?;
    assert_eq!(body["uri_sans"], "spiffe://example.org/c");
    assert_eq!(body["ttl"], "1h");
    let pem = body["csr"].as_str().ok_or("no csr")?;
    assert!(
        pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"),
        "{pem}"
    );
    Ok(())
}

#[test]
fn the_leaf_is_read_from_the_answer() -> Result<(), Box<dyn std::error::Error>> {
    let (cert, _) = tunnelward_testpki::CONNECTOR;
    let answer = serde_json::json!({"data": {
        "certificate": enrol::pem("CERTIFICATE", cert),
        "issuing_ca": "ignored",
    }});
    assert_eq!(leaf(&serde_json::to_vec(&answer)?)?, cert);
    let refusal = br#"{"errors":["permission denied"]}"#;
    assert!(leaf(refusal).is_err());
    Ok(())
}

type Res = Result<(), Box<dyn std::error::Error>>;

/// A Vault at the fake API, with its token file, CA and roots.
async fn fake(
    api: &std::sync::Arc<crate::operator::fake_api::FakeApi>,
) -> Result<(Vault, Arc<RootCertStore>), Box<dyn std::error::Error>> {
    let (addr, dir) = crate::operator::fake_api::listen(api.clone()).await;
    let roots = crate::agents::system_roots(Some(dir.join("ca.crt")))?;
    let vault = Vault {
        addr: format!("{addr}/"),
        mount: "/pki/".into(),
        token_file: Some(dir.join("token")),
        namespace: Some("team".into()),
        ..vault()
    };
    Ok((vault, roots))
}

#[tokio::test]
async fn a_role_signs_with_the_token_and_namespace_sent() -> Res {
    let api = std::sync::Arc::new(crate::operator::fake_api::FakeApi::default());
    let (cert, _) = tunnelward_testpki::CONNECTOR;
    let answer = serde_json::json!({"data": {"certificate": enrol::pem("CERTIFICATE", cert)}});
    api.reply(
        "/v1/pki/sign/connector",
        hyper::StatusCode::OK,
        answer.to_string(),
    );
    let (vault, roots) = fake(&api).await?;
    let key = enrol::new_key()?;
    let leaf = sign(&vault, &key, "spiffe://example.org/c", roots).await?;
    assert_eq!(leaf, cert);
    assert_eq!(api.seen(), ["POST /v1/pki/sign/connector"]);
    assert_eq!(
        api.header("x-vault-token"),
        ["t0ken"],
        "read from the file, trimmed"
    );
    assert_eq!(api.header("x-vault-namespace"), ["team"]);
    Ok(())
}

#[tokio::test]
async fn a_refusal_is_vaults_and_a_missing_token_file_is_named() -> Res {
    let api = std::sync::Arc::new(crate::operator::fake_api::FakeApi::default());
    let refusal = r#"{"errors":["permission denied"]}"#;
    api.refuse("/sign/", hyper::StatusCode::FORBIDDEN, refusal);
    let (vault, roots) = fake(&api).await?;
    let key = enrol::new_key()?;
    let error = sign(&vault, &key, "spiffe://example.org/c", roots.clone())
        .await
        .err()
        .unwrap_or_default();
    assert!(error.starts_with("Vault: "), "{error}");
    let vault = Vault {
        token_file: Some("/nonexistent/vault-token".into()),
        ..vault
    };
    let error = sign(&vault, &key, "spiffe://example.org/c", roots)
        .await
        .err()
        .unwrap_or_default();
    assert!(error.starts_with("/nonexistent/vault-token: "), "{error}");
    assert_eq!(api.seen().len(), 1, "no request without a token");
    Ok(())
}

#[test]
fn the_vault_section_needs_https_and_mounts_pki_by_default() -> Res {
    // Its own CA, so the test does not depend on the host's bundle.
    let ca = std::env::temp_dir().join(format!("tw-vault-ca-{}.pem", std::process::id()));
    std::fs::write(
        &ca,
        tunnelward_testpki::pem("CERTIFICATE", tunnelward_testpki::CA),
    )?;
    // A literal string: Windows backslashes need no escaping.
    let ca_toml = ca.display();
    let part = |addr: &str| -> Result<VaultPart, toml::de::Error> {
        toml::from_str(&format!(
            "addr = \"{addr}\"\nrole = \"connector\"\nstate_dir = \"state\"\nca = '{ca_toml}'\n"
        ))
    };
    let base = Path::new("/etc/tunnelward");
    let error = issuer(base, &part("http://vault:8200")?)
        .err()
        .unwrap_or_default();
    assert_eq!(
        error,
        "[identity.vault] addr \"http://vault:8200\": give an https:// URL"
    );
    let enrol = issuer(base, &part("https://vault:8200")?)?;
    let crate::enrolled::Issuer::Vault(vault) = enrol.issuer else {
        return Err("not a Vault issuer".into());
    };
    assert_eq!(vault.mount, "pki");
    assert_eq!(enrol.state_dir, base.join("state"));
    Ok(std::fs::remove_file(ca)?)
}
