// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use tokio::net::TcpListener;
use tunnelward_crypto::{ClientAuth, KeyExchange, server_config};
use tunnelward_gateway::{Config, Enrolment, Gateway, Tokens};
use tunnelward_identity::enrol::Ca;
use tunnelward_proto::ALPNS;
use tunnelward_testpki as pki;

type Res = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const ID: &str = "spiffe://example.org/connector";

/// A gateway enrolling on a TLS ingress, each SVID valid for
/// `lifetime`: its tokens and its ingress URL.
async fn gateway(
    name: &str,
    lifetime: Duration,
) -> Result<(Tokens, String, PathBuf), Box<dyn std::error::Error + Send + Sync>> {
    let dir = std::env::temp_dir().join(format!("tw-enrolled-{name}-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir);
    let (cert, key) = Ca::generate("CA", Duration::from_secs(86_400), SystemTime::now())?;
    let tokens = Tokens::new(dir.join("tokens"));
    let enrolment = Enrolment::new(Ca::load(&cert, &key)?, tokens.clone(), lifetime)?;
    let id = || pki::identity(pki::GATEWAY);
    let connectors = server_config(
        id(),
        ClientAuth::Required(pki::roots(pki::CA)?),
        KeyExchange::default(),
        &ALPNS,
    )?;
    let mut config = Config::new(Arc::new(connectors));
    let ingress = server_config(
        id(),
        ClientAuth::None,
        KeyExchange::default(),
        &[b"http/1.1"],
    )?;
    config.ingress.tls = Some(Arc::new(ingress));
    config.ingress.enrolment = Some(Arc::new(enrolment));
    let gateway = Gateway::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("https://{}", listener.local_addr()?);
    tokio::spawn(async move { gateway.serve_ingress(listener).await });
    Ok((tokens, url, dir))
}

fn enrol_config(
    url: String,
    dir: &Path,
) -> Result<Enrol, Box<dyn std::error::Error + Send + Sync>> {
    Ok(Enrol {
        issuer: Issuer::Gateway {
            url,
            token_file: Some(dir.join("token")),
        },
        state_dir: dir.join("state"),
        roots: pki::roots(pki::CA)?,
    })
}

#[tokio::test]
async fn a_token_enrols_and_a_restart_needs_none() -> Res {
    let (tokens, url, dir) = gateway("restart", Duration::from_secs(3600)).await?;
    let token = tokens.issue(ID, Duration::from_secs(60), SystemTime::now())?;
    std::fs::write(dir.join("token"), format!("{token}\n"))?;
    let config = enrol_config(url, &dir)?;
    let (rotating, keeper) = start(config.clone(), ID.into()).await?;
    keeper.abort();
    let first = rotating.leaf().to_vec();
    assert_eq!(tunnelward_identity::spiffe_id(&first)?, ID);
    std::fs::remove_file(dir.join("token"))?;
    let (again, keeper) = start(config, ID.into()).await?;
    keeper.abort();
    assert_eq!(again.leaf().as_ref(), first.as_slice(), "the kept SVID");
    Ok(())
}

#[tokio::test]
async fn a_due_svid_is_renewed_with_a_new_key() -> Res {
    // Ten seconds of life, backdated a minute: due at once.
    let (tokens, url, dir) = gateway("renew", Duration::from_secs(10)).await?;
    let token = tokens.issue(ID, Duration::from_secs(60), SystemTime::now())?;
    std::fs::write(dir.join("token"), token)?;
    let config = enrol_config(url, &dir)?;
    let held = first(&config, ID).await?;
    let renewed = first(&config, ID).await?;
    assert_ne!(renewed.cert, held.cert);
    assert_ne!(
        enrol::public_key(&renewed.cert),
        enrol::public_key(&held.cert)
    );
    let kept = load(&config.state_dir).ok_or("nothing kept")?;
    assert_eq!(kept.cert, renewed.cert, "the renewal is kept");
    Ok(())
}

#[tokio::test]
async fn an_svid_for_another_identity_is_refused() -> Res {
    let (tokens, url, dir) = gateway("other", Duration::from_secs(3600)).await?;
    let token = tokens.issue(
        "spiffe://example.org/rival",
        Duration::from_secs(60),
        SystemTime::now(),
    )?;
    std::fs::write(dir.join("token"), token)?;
    let err = first(&enrol_config(url, &dir)?, ID)
        .await
        .err()
        .unwrap_or_default();
    assert!(err.contains("is not the certificate's"), "{err}");
    assert!(load(&dir.join("state")).is_none(), "nothing kept");
    Ok(())
}

#[tokio::test]
async fn a_due_svid_is_renewed_in_the_background_and_applied() -> Res {
    // Ten seconds of life, backdated a minute: due as soon as it runs.
    let (tokens, url, dir) = gateway("keep", Duration::from_secs(10)).await?;
    let token = tokens.issue(ID, Duration::from_secs(60), SystemTime::now())?;
    std::fs::write(dir.join("token"), token)?;
    let config = enrol_config(url, &dir)?;
    let (rotating, keeper) = start(config.clone(), ID.into()).await?;
    let first = rotating.leaf().to_vec();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while rotating.leaf().as_ref() == first.as_slice() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "not renewed within 10 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    keeper.abort();
    let now_used = rotating.leaf().to_vec();
    assert_eq!(tunnelward_identity::spiffe_id(&now_used)?, ID);
    let kept = load(&config.state_dir).ok_or("nothing kept")?;
    assert_eq!(kept.cert, now_used, "the renewal applied is the one kept");
    Ok(())
}

#[tokio::test]
async fn a_failed_renewal_keeps_the_svid_meanwhile() -> Res {
    let (tokens, url, dir) = gateway("renew-fails", Duration::from_secs(10)).await?;
    let token = tokens.issue(ID, Duration::from_secs(60), SystemTime::now())?;
    std::fs::write(dir.join("token"), token)?;
    let held = first(&enrol_config(url, &dir)?, ID).await?;
    // Due for renewal, and the gateway is gone: the kept SVID serves.
    let gone = enrol_config("https://127.0.0.1:1".into(), &dir)?;
    let meanwhile = first(&gone, ID).await?;
    assert_eq!(meanwhile.cert, held.cert);
    Ok(())
}

#[tokio::test]
async fn a_refused_token_is_an_enrolment_error() -> Res {
    let (_, url, dir) = gateway("token-refused", Duration::from_secs(10)).await?;
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("token"), "not-a-token")?;
    let err = first(&enrol_config(url, &dir)?, ID)
        .await
        .err()
        .unwrap_or_default();
    assert!(err.starts_with("enrolment: "), "{err}");
    Ok(())
}

/// The live server `scripts/identity-e2e.sh` started: its address,
/// its TLS CA and its PKI root, both PEM files.
fn live_vault(dir: &Path) -> Result<(Enrol, PathBuf), Box<dyn std::error::Error + Send + Sync>> {
    let var = |name: &str| std::env::var(name).map_err(|_| format!("set {name}"));
    let vault = crate::vault::Vault {
        addr: var("TW_VAULT_ADDR")?,
        mount: "pki".into(),
        role: "connector".into(),
        token_file: None,
        namespace: None,
        ttl: Some("90s".into()),
    };
    let enrol = Enrol {
        issuer: Issuer::Vault(vault),
        state_dir: dir.join("state"),
        roots: crate::agents::system_roots(Some(var("TW_VAULT_CA")?.into()))?,
    };
    Ok((enrol, var("TW_VAULT_PKI_ROOT")?.into()))
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao dev server: scripts/identity-e2e.sh"]
async fn a_vault_signed_svid_is_accepted_and_renewed() -> Res {
    let dir = std::env::temp_dir().join(format!("tw-enrolled-vault-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir);
    let (enrol, pki_root) = live_vault(&dir)?;
    let (rotating, keeper) = start(enrol.clone(), ID.into()).await?;
    keeper.abort();
    assert_eq!(
        crate::testing::handshake(&pki_root, rotating.clone()).await?,
        ID
    );
    let held = load(&enrol.state_dir).ok_or("nothing kept")?;
    let renewed = renew(&enrol, ID, &held).await?;
    assert_ne!(
        enrol::public_key(&renewed.cert),
        enrol::public_key(&held.cert),
        "a new key"
    );
    rotating.set(renewed.identity())?;
    assert_eq!(
        crate::testing::handshake(&pki_root, rotating).await?,
        ID,
        "the renewed SVID"
    );
    let refused = issue(&enrol, "spiffe://other.example/connector")
        .await
        .err()
        .unwrap_or_default();
    assert!(
        refused.contains("Vault: status 400"),
        "the role refuses another trust domain: {refused}"
    );
    Ok(())
}

#[test]
fn a_mismatched_pair_is_not_kept() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("tw-enrolled-pair-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir);
    let (cert, _) = pki::CONNECTOR;
    save(
        &dir,
        &Held {
            cert: cert.to_vec(),
            key: enrol::new_key()?,
        },
    )?;
    assert!(load(&dir).is_none());
    Ok(())
}
