// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Admission by passmcp attestation (FR-5, ADR 0009), end to end: a
//! route that requires one refuses a connector without it (TW-R006) or
//! with a bad one (TW-R007), admits one with a cosign-signed statement,
//! and drains it when the statement is revoked. The audit log records
//! which statement admitted a connector (FR-10).

mod common;

use std::sync::Arc;
use std::time::Duration;

use tunnelward_attest::{Admission, Limits, Revoked, Rule, Target, TrustedKey};
use tunnelward_connector::{Error, Registered, register};
use tunnelward_gateway::Gateway;
use tunnelward_proto::{Register, RejectCode};

use common::{
    Res, audit_sink, connector_config, gateway_config, get, logged, registration, start,
    start_connector,
};

const KEY: &[u8] = include_bytes!("../../tw-attest/tests/vectors/cosign-p256.pub");
const BUNDLE: &[u8] = include_bytes!("../../tw-attest/tests/vectors/cosign-bundle.json");
const TAMPERED: &[u8] = include_bytes!("../../tw-attest/tests/vectors/tampered-bundle.json");

/// `pay` needs a statement about passmcp's fixture target; its run is
/// from 2026-09-22, so the rule accepts old ones (freshness is tested in
/// tunnelward-attest) and its one failed check.
fn admission(revoked: Revoked) -> Res<Arc<Admission>> {
    let mut rule = Rule::new("pay", vec![Target::http("https://mcp.example.com/mcp")]);
    rule.max_age = Duration::from_secs(100 * 365 * 86_400);
    rule.max_fail = 1;
    let key = TrustedKey::from_pem(KEY)?;
    Ok(Arc::new(Admission::new(
        vec![key],
        vec![rule],
        revoked,
        Limits::default(),
    )))
}

async fn gateway() -> Res<(Gateway, String)> {
    let mut config = gateway_config()?;
    config.limits.registrations_per_minute = 0;
    config.attestation = Some(admission(Revoked::default())?);
    start(config).await
}

fn claim(id: u8, routes: &[&str], attestation: Option<&[u8]>) -> Register {
    Register {
        attestation: attestation.map(<[u8]>::to_vec),
        ..registration(id, routes, &[])
    }
}

async fn refusal(addr: &str, register_as: Register) -> Res<(RejectCode, String)> {
    match register(&connector_config(addr, register_as)?).await {
        Err(Error::Rejected(r)) => Ok((r.code, r.reason)),
        Err(other) => Err(format!("failed without a Reject: {other}").into()),
        Ok(Registered { .. }) => Err("registered".into()),
    }
}

/// The hex SHA-256 of the statement the bundle signs.
fn statement_digest() -> String {
    let statement = include_bytes!("../../tw-attest/tests/vectors/statement.json");
    tunnelward_audit::digest(statement)
}

#[tokio::test]
async fn a_ruled_route_needs_a_valid_signed_statement() -> Res<()> {
    let (_gateway, addr) = gateway().await?;
    let (code, reason) = refusal(&addr, claim(1, &["pay"], None)).await?;
    assert_eq!(code, RejectCode::AttestationRequired, "{reason}");
    let (code, reason) = refusal(&addr, claim(2, &["pay"], Some(TAMPERED))).await?;
    assert_eq!(code, RejectCode::AttestationInvalid);
    assert!(reason.contains("trusted key"), "{reason}");
    let (code, _) = refusal(&addr, claim(3, &["pay"], Some(b"{}"))).await?;
    assert_eq!(code, RejectCode::AttestationInvalid);
    Ok(())
}

#[tokio::test]
async fn an_attested_connector_serves_its_route() -> Res<()> {
    let (gateway, addr) = gateway().await?;
    let _pay = start_connector(&addr, "pay", claim(1, &["pay"], Some(BUNDLE))).await?;
    let _open = start_connector(&addr, "open", claim(2, &["open"], None)).await?;
    assert_eq!(get(&gateway, "/pay/x").await?.1, "pay GET /pay/x");
    assert_eq!(get(&gateway, "/open/x").await?.1, "open GET /open/x");
    Ok(())
}

#[tokio::test]
async fn the_audit_log_records_the_statement_a_connector_was_admitted_with() -> Res<()> {
    let (sink, path) = audit_sink("attested")?;
    let mut config = gateway_config()?;
    config.attestation = Some(admission(Revoked::default())?);
    config.audit = Some(sink.clone());
    let (_gateway, addr) = start(config).await?;
    let _pay = start_connector(&addr, "pay", claim(1, &["pay"], Some(BUNDLE))).await?;
    refusal(&addr, claim(2, &["pay"], None)).await?;
    let entries = logged(&sink, &path, "registration")?;
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(entries[0]["decision"], "accepted");
    assert_eq!(entries[0]["attestation"], statement_digest());
    assert_eq!(entries[1]["decision"], "refused");
    assert_eq!(entries[1]["error"], RejectCode::AttestationRequired.id());
    assert!(entries[1].get("attestation").is_none());
    Ok(())
}

#[tokio::test]
async fn revoking_a_statement_drains_its_connectors() -> Res<()> {
    let (gateway, addr) = gateway().await?;
    let _pay = start_connector(&addr, "pay", claim(1, &["pay"], Some(BUNDLE))).await?;
    let _open = start_connector(&addr, "open", claim(2, &["open"], None)).await?;
    let revoked = Revoked::parse(&statement_digest(), 1)?;
    let report = gateway.set_admission(Some(admission(revoked)?)).await;
    assert_eq!(report.sessions, 1, "only the attested connection drains");
    let (code, reason) = refusal(&addr, claim(3, &["pay"], Some(BUNDLE))).await?;
    assert_eq!(code, RejectCode::AttestationInvalid);
    assert!(reason.contains("revoked"), "{reason}");
    assert_eq!(get(&gateway, "/open/x").await?.1, "open GET /open/x");
    Ok(())
}

#[tokio::test]
async fn turning_admission_off_admits_without_a_statement() -> Res<()> {
    let (gateway, addr) = gateway().await?;
    let report = gateway.set_admission(None).await;
    assert_eq!(report.sessions, 0);
    let _pay = start_connector(&addr, "pay", claim(1, &["pay"], None)).await?;
    assert_eq!(get(&gateway, "/pay/x").await?.1, "pay GET /pay/x");
    Ok(())
}

#[tokio::test]
async fn a_connector_reads_its_statement_at_every_registration() -> Res<()> {
    let (_gateway, addr) = gateway().await?;
    let dir = std::env::temp_dir().join(format!("tw-attest-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let file = dir.join("bundle.json");
    let _ = std::fs::remove_file(&file);
    let mut config = connector_config(&addr, claim(1, &["pay"], None))?;
    config.attestation_file = Some(file.clone());
    let missing = register(&config).await;
    assert!(
        matches!(&missing, Err(e) if e.id() == "TW-C008"),
        "{missing:?}"
    );
    let max = usize::try_from(config.limits.max_frame_len)?;
    std::fs::write(&file, vec![b' '; max + 1])?;
    let large = register(&config).await;
    assert!(matches!(&large, Err(e) if e.id() == "TW-C008"), "{large:?}");
    std::fs::write(&file, BUNDLE)?;
    assert!(register(&config).await.is_ok());
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
