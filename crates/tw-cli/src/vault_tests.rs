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
