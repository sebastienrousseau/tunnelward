// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Test helpers shared by the identity sources' live tests
//! (`scripts/identity-e2e.sh`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use tokio::net::TcpListener;
use tunnelward_crypto::rustls::ServerConfig;
use tunnelward_crypto::rustls::pki_types::ServerName;
use tunnelward_crypto::{
    ClientAuth, KeyExchange, RotatingIdentity, client_config_rotating, server_config,
};
use tunnelward_proto::ALPN;
use tunnelward_testpki as pki;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// The SPIFFE ID a gateway trusting only `pki_root` (PEM) reads from the
/// client certificate `rotating` presents.
pub(crate) async fn handshake(
    pki_root: &Path,
    rotating: Arc<RotatingIdentity>,
) -> Result<String, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let accept = tokio::spawn(accept_one(listener, gateway(pki_root)?));
    connect(address, rotating).await?;
    let leaf = accept.await??;
    Ok(tunnelward_identity::spiffe_id(&leaf)?)
}

/// The gateway's connector listener, trusting only `pki_root`.
fn gateway(pki_root: &Path) -> Result<Arc<ServerConfig>, Error> {
    let trusted = crate::agents::system_roots(Some(pki_root.to_path_buf()))?;
    let server = server_config(
        pki::identity(pki::GATEWAY),
        ClientAuth::Required(trusted),
        KeyExchange::default(),
        &[ALPN],
    )?;
    Ok(Arc::new(server))
}

/// The client certificate of the first connection to `listener`.
async fn accept_one(listener: TcpListener, server: Arc<ServerConfig>) -> Result<Vec<u8>, Error> {
    let (tcp, _) = listener.accept().await?;
    let tls = tokio_rustls::TlsAcceptor::from(server).accept(tcp).await?;
    let leaf = tls.get_ref().1.peer_certificates().and_then(|c| c.first());
    Ok(leaf.ok_or("no client certificate")?.to_vec())
}

/// A connector's handshake with `address`, presenting `rotating`.
async fn connect(address: SocketAddr, rotating: Arc<RotatingIdentity>) -> Result<(), Error> {
    let roots = pki::roots(pki::CA)?;
    let client = client_config_rotating(roots, rotating, KeyExchange::default(), &[ALPN])?;
    let name = ServerName::try_from(pki::GATEWAY_NAME)?;
    let tcp = tokio::net::TcpStream::connect(address).await?;
    let _tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(name, tcp)
        .await?;
    Ok(())
}
