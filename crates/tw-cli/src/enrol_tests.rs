// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

type Res = Result<(), Box<dyn std::error::Error>>;

fn scratch(name: &str) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("tw-cli-enrol-{name}-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn section(ttl: Option<u64>) -> Section {
    Section {
        ca_cert: "ca.crt".into(),
        ca_key: "ca.key".into(),
        tokens: "tokens".into(),
        svid_ttl_secs: ttl,
    }
}

#[test]
fn a_made_ca_loads_and_is_not_overwritten() -> Res {
    let dir = scratch("ca")?;
    make_ca(&dir.join("ca.crt"), &dir.join("ca.key"), "Test", 30)?;
    let mut problems = Problems::new();
    assert!(
        check(&dir, &section(None), &mut problems).is_some(),
        "{problems:?}"
    );
    assert!(make_ca(&dir.join("ca.crt"), &dir.join("other.key"), "Test", 30).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("ca.key"))?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    Ok(())
}

type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A gateway file in `dir` whose `[tls] client_ca` is a CA no test
/// certificate chains to, with `[enrolment]`.
fn gateway_file(dir: &Path) -> Fallible<PathBuf> {
    use tunnelward_testpki as pki;
    make_ca(&dir.join("ca.crt"), &dir.join("ca.key"), "Test", 30)?;
    for (name, label, der) in [
        ("gateway.crt", "CERTIFICATE", pki::GATEWAY.0),
        ("gateway.key", "PRIVATE KEY", pki::GATEWAY.1),
        ("other.crt", "CERTIFICATE", pki::OTHER_CA),
    ] {
        std::fs::write(dir.join(name), pki::pem(label, der))?;
    }
    let path = dir.join("gateway.toml");
    std::fs::write(
        &path,
        "[listen]\nconnectors = \"127.0.0.1:0\"\ningress = \"127.0.0.1:0\"\n\
         [tls]\ncert = \"gateway.crt\"\nkey = \"gateway.key\"\nclient_ca = \"other.crt\"\n\
         [enrolment]\nca_cert = \"ca.crt\"\nca_key = \"ca.key\"\ntokens = \"tokens\"\n",
    )?;
    Ok(path)
}

/// A registration with `addr` presenting an SVID `ca` issues.
fn session(addr: String, ca: &Ca) -> Fallible<tunnelward_connector::Config> {
    use tunnelward_crypto::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tunnelward_crypto::{Identity, KeyExchange, client_config};
    use tunnelward_testpki as pki;
    let key = enrol::new_key()?;
    let wanted = enrol::requested_key(&enrol::request(&key)?)?;
    let svid = ca.issue(ID, &wanted, Duration::from_secs(600), SystemTime::now())?;
    let identity = Identity {
        chain: vec![CertificateDer::from(svid)],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    };
    let alpn = tunnelward_proto::ALPNS;
    let tls = client_config(
        pki::roots(pki::CA)?,
        Some(identity),
        KeyExchange::default(),
        &alpn,
    )?;
    Ok(tunnelward_connector::Config {
        gateway: addr,
        server_name: ServerName::try_from(pki::GATEWAY_NAME)?.to_owned(),
        tls: Arc::new(tls),
        register: tunnelward_proto::Register {
            version: tunnelward_proto::PROTOCOL_VERSION,
            connector_id: tunnelward_proto::ConnectorId([1; 16]),
            spiffe_id: ID.into(),
            routes: vec!["mcp".into()],
            domains: Vec::new(),
            mcp: None,
            attestation: None,
            capacity: 1,
        },
        limits: tunnelward_proto::Limits::default(),
        handshake_timeout: Duration::from_secs(5),
        attestation_file: None,
        pinned: None,
    })
}

const ID: &str = "spiffe://example.org/connector";

/// The gateway file's connector listener accepts an SVID the
/// enrolment CA issued, though `[tls] client_ca` names another CA.
#[tokio::test]
async fn the_connector_listener_trusts_the_enrolment_ca() -> Fallible<()> {
    let dir = scratch("trust")?;
    let path = gateway_file(&dir)?;
    let checked =
        crate::config::check(&path, crate::config::load(&path)?).map_err(|p| p.join("; "))?;
    assert!(
        checked.gateway.ingress.enrolment.is_some(),
        "the ingress enrols"
    );
    let gateway = tunnelward_gateway::Gateway::new(checked.gateway);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(async move { gateway.serve_connectors(listener).await });
    let ca = load_ca(&dir, &section(None))?;
    assert!(
        tunnelward_connector::register(&session(addr, &ca)?)
            .await
            .is_ok()
    );
    Ok(())
}

#[test]
fn a_lifetime_out_of_range_and_a_mismatched_key_are_problems() -> Res {
    let dir = scratch("problems")?;
    make_ca(&dir.join("ca.crt"), &dir.join("ca.key"), "Test", 30)?;
    let mut problems = Problems::new();
    let _checked = check(&dir, &section(Some(10)), &mut problems);
    assert!(problems.iter().any(|p| p.contains("svid_ttl_secs 10")));
    make_ca(&dir.join("b.crt"), &dir.join("b.key"), "Other", 30)?;
    let mut mixed = section(None);
    mixed.ca_key = "b.key".into();
    let mut problems = Problems::new();
    assert!(check(&dir, &mixed, &mut problems).is_none());
    assert!(
        problems
            .iter()
            .any(|p| p.contains("not the CA certificate's key"))
    );
    Ok(())
}
