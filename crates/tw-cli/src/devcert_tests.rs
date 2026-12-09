// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn lengths_use_the_short_and_long_forms() {
    assert_eq!(tlv(0x04, &[1, 2]), vec![0x04, 2, 1, 2]);
    let long = tlv(0x04, &[0; 200]);
    assert_eq!(&long[..3], &[0x04, 0x81, 200]);
    let longer = tlv(0x04, &[0; 300]);
    assert_eq!(&longer[..4], &[0x04, 0x82, 0x01, 0x2c]);
}

#[test]
fn civil_dates_match_known_days() {
    assert_eq!(civil(0), (1970, 1, 1));
    assert_eq!(civil(11_016), (2000, 2, 29));
    assert_eq!(civil(20_765), (2026, 11, 8));
}

type Conns = (
    tunnelward_crypto::rustls::ClientConnection,
    tunnelward_crypto::rustls::ServerConnection,
);

/// One round trip of handshake bytes, client first.
fn exchange((c, s): &mut Conns) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = Vec::new();
    c.write_tls(&mut buf)?;
    s.read_tls(&mut buf.as_slice())?;
    s.process_new_packets()?;
    let mut back = Vec::new();
    s.write_tls(&mut back)?;
    c.read_tls(&mut back.as_slice())?;
    c.process_new_packets()?;
    Ok(())
}

/// Runs a handshake between `client` and `server` in memory.
fn handshake(
    client: tunnelward_crypto::rustls::ClientConfig,
    server: tunnelward_crypto::rustls::ServerConfig,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use tunnelward_crypto::rustls::pki_types::ServerName;
    use tunnelward_crypto::rustls::{ClientConnection, ServerConnection};
    let name = ServerName::try_from(name.to_owned())?;
    let mut conns = (
        ClientConnection::new(std::sync::Arc::new(client), name)?,
        ServerConnection::new(std::sync::Arc::new(server))?,
    );
    for _ in 0..10 {
        exchange(&mut conns)?;
        if !conns.0.is_handshaking() && !conns.1.is_handshaking() {
            return Ok(());
        }
    }
    Err("the handshake did not finish".into())
}

fn roots(
    cert: CertificateDer<'static>,
) -> Result<std::sync::Arc<tunnelward_crypto::rustls::RootCertStore>, Box<dyn std::error::Error>> {
    let mut roots = tunnelward_crypto::rustls::RootCertStore::empty();
    roots.add(cert)?;
    Ok(std::sync::Arc::new(roots))
}

fn configs(
    server: (Identity, CertificateDer<'static>),
    client: (Identity, CertificateDer<'static>),
    client_trusts: CertificateDer<'static>,
) -> Result<
    (
        tunnelward_crypto::rustls::ClientConfig,
        tunnelward_crypto::rustls::ServerConfig,
    ),
    Box<dyn std::error::Error>,
> {
    use tunnelward_crypto::{ClientAuth, KeyExchange, client_config, server_config};
    let alpn: [&[u8]; 1] = [b"tw/1"];
    let server_tls = server_config(
        server.0,
        ClientAuth::Required(roots(client.1)?),
        KeyExchange::default(),
        &alpn,
    )?;
    let client_tls = client_config(
        roots(client_trusts)?,
        Some(client.0),
        KeyExchange::default(),
        &alpn,
    )?;
    Ok((client_tls, server_tls))
}

#[test]
fn two_self_signed_certificates_complete_mutual_tls() -> Result<(), Box<dyn std::error::Error>> {
    let server = self_signed("gateway.dev.tunnelward.invalid", None)?;
    let server_cert = server.1.clone();
    let (client_tls, server_tls) = configs(
        server,
        self_signed("connector.dev.tunnelward.invalid", None)?,
        server_cert,
    )?;
    handshake(client_tls, server_tls, "gateway.dev.tunnelward.invalid")
}

#[test]
fn another_certificate_is_not_trusted() -> Result<(), Box<dyn std::error::Error>> {
    let server = self_signed("gateway.dev.tunnelward.invalid", None)?;
    let (stranger, _) = self_signed("gateway.dev.tunnelward.invalid", None)?;
    let (_, other_cert) = self_signed("gateway.dev.tunnelward.invalid", None)?;
    drop(stranger);
    let (client_tls, server_tls) = configs(
        server,
        self_signed("connector.dev.tunnelward.invalid", None)?,
        other_cert,
    )?;
    assert!(handshake(client_tls, server_tls, "gateway.dev.tunnelward.invalid").is_err());
    Ok(())
}

#[test]
fn the_wrong_name_is_not_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let server = self_signed("gateway.dev.tunnelward.invalid", None)?;
    let server_cert = server.1.clone();
    let (client_tls, server_tls) = configs(
        server,
        self_signed("connector.dev.tunnelward.invalid", None)?,
        server_cert,
    )?;
    assert!(handshake(client_tls, server_tls, "elsewhere.invalid").is_err());
    Ok(())
}

#[test]
fn a_spiffe_id_makes_it_an_svid() -> Result<(), Box<dyn std::error::Error>> {
    let id = "spiffe://dev.tunnelward.invalid/connector";
    let (_, svid) = self_signed("connector.dev.tunnelward.invalid", Some(id))?;
    assert_eq!(tunnelward_identity::spiffe_id(svid.as_ref())?, id);
    let (_, plain) = self_signed("gateway.dev.tunnelward.invalid", None)?;
    assert_eq!(
        tunnelward_identity::spiffe_id(plain.as_ref()),
        Err(tunnelward_identity::SvidError::NoSpiffeId)
    );
    Ok(())
}

#[test]
fn utc_time_is_two_digit_years() -> Result<(), DevCertError> {
    let at = UNIX_EPOCH + Duration::from_secs(20_765 * 86_400 + 3_723);
    assert_eq!(utc_time(at)?, tlv(0x17, b"261108010203Z"));
    Ok(())
}
