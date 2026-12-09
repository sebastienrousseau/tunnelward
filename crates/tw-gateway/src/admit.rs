// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Admitting one connector connection.

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tunnelward_proto::io::{ReadError, read_frame, write_frame};
use tunnelward_proto::{
    ALPNS, Accept, ConnectorId, Frame, MAX_REASON_LEN, Register, Reject, RejectCode,
};

use crate::attempt::{Attempt, Verdict};
use crate::claims::Rules;
use crate::kill::Killable;
use crate::registry::{Link, Reservation};
use crate::{AdmitError, Gateway};
use tunnelward_identity::spiffe_id;

/// An admitted registration: the frame, the claims it holds, and the
/// digest of the attestation it was admitted with.
type Decided<'a> = (Register, Reservation<'a>, Option<[u8; 32]>);

/// What a decoded first frame turned into.
enum Outcome {
    Admit(Register),
    Refuse(RejectCode, String),
}

impl Gateway {
    /// Admits one connector connection: TLS, ALPN, the register frame, the
    /// answer, then the HTTP/2 client. Returns once the connector is
    /// routable; its connection is driven on a spawned task and the
    /// connector leaves the registry when the connection ends.
    ///
    /// # Errors
    ///
    /// The step that failed. A refused registration is answered with a
    /// [`Reject`] before [`AdmitError::Rejected`] is returned.
    pub async fn admit<IO>(&self, io: IO) -> Result<ConnectorId, AdmitError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.admit_from(io, None).await
    }

    /// [`Gateway::admit`], recording the connector's address so a drain can
    /// select it ([`DrainTarget::Peer`](crate::DrainTarget::Peer)).
    ///
    /// # Errors
    ///
    /// As [`Gateway::admit`].
    pub async fn admit_from<IO>(
        &self,
        io: IO,
        peer: Option<IpAddr>,
    ) -> Result<ConnectorId, AdmitError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let config = &self.inner.config;
        // Counted on arrival, so attempts that fail later count too.
        let limited =
            peer.is_some_and(|ip| self.inner.registrations.check(ip, Instant::now()).is_err());
        let (mut tls, outcome, mut attempt) =
            timeout(config.registration_timeout, self.handshake(io))
                .await
                .map_err(|_| AdmitError::Timeout)??;
        attempt.peer = peer;
        let sink = config.audit.as_deref();
        let (register, _reservation, attested) = match self.decide(outcome, limited) {
            Ok(admitted) => admitted,
            Err((code, reason)) => {
                let reason = printable(&reason);
                attempt.record(sink, Verdict::Refused(code, &reason));
                return self.refuse(&mut tls, code, reason).await;
            }
        };
        let accept = Frame::Accept(Accept {
            lease_secs: config.lease_secs,
            limits: config.limits.stream,
        });
        write_frame(&mut tls, &accept, &config.limits)
            .await
            .map_err(AdmitError::Write)?;
        let connected = self.connect(tls, register, peer, attested).await;
        let verdict = match &connected {
            Ok(_) => Verdict::Accepted(attested),
            Err(e) => Verdict::Failed(e.id(), e.to_string()),
        };
        attempt.record(sink, verdict);
        connected
    }

    async fn handshake<IO>(&self, io: IO) -> Result<(TlsStream<IO>, Outcome, Attempt), AdmitError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let mut tls = self.acceptor().accept(io).await.map_err(AdmitError::Tls)?;
        // `tw/2` or `tw/1`: a `tw/1` connector sends no tool names.
        if !tls
            .get_ref()
            .1
            .alpn_protocol()
            .is_some_and(|p| ALPNS.contains(&p))
        {
            return Err(AdmitError::Alpn);
        }
        let cert = tls.get_ref().1.peer_certificates().and_then(<[_]>::first);
        let proven = cert.map(|c| spiffe_id(c.as_ref()).map_err(|e| e.to_string()));
        let mut attempt = Attempt::default();
        attempt.certificate = proven.clone().and_then(Result::ok);
        let outcome = match read_frame(&mut tls, &self.inner.config.limits).await {
            Ok(Frame::Register(r)) => {
                attempt.claims(&r);
                checked(proven, r)
            }
            Ok(_) => Outcome::Refuse(RejectCode::Malformed, "expected a Register frame".into()),
            Err(ReadError::Decode(e)) => Outcome::Refuse(e.reject_code(), e.to_string()),
            Err(e) => return Err(AdmitError::Read(e)),
        };
        Ok((tls, outcome, attempt))
    }

    /// Admits a decoded registration unless its source is over its rate,
    /// a claimed route's attestation rule is not met (FR-5), or its claims
    /// do not fit ([`crate::claims::check`]). The reservation holds its
    /// claims until the connector is registered.
    fn decide(&self, outcome: Outcome, limited: bool) -> Result<Decided<'_>, (RejectCode, String)> {
        let register = match outcome {
            Outcome::Admit(r) => r,
            Outcome::Refuse(code, reason) => return Err((code, reason)),
        };
        if limited {
            let per_minute = self.inner.config.limits.registrations_per_minute;
            let reason = format!("more than {per_minute} registrations a minute from this source");
            return Err((RejectCode::RateLimited, reason));
        }
        let attested = self.attest(&register)?;
        let config = &self.inner.config;
        tools_match(&register)?;
        let rules = Rules {
            max_domains: config.limits.max_domains,
            max_routes_per_identity: config.limits.max_routes_per_identity,
            owners: &config.route_owners,
            unique_tool_names: config.unique_tool_names,
        };
        let reservation = self.inner.registry.reserve(&register, &rules)?;
        Ok((register, reservation, attested))
    }

    async fn refuse<IO>(
        &self,
        tls: &mut TlsStream<IO>,
        code: RejectCode,
        reason: String,
    ) -> Result<ConnectorId, AdmitError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let reject = Frame::Reject(Reject {
            code,
            reason: printable(&reason),
        });
        write_frame(tls, &reject, &self.inner.config.limits)
            .await
            .map_err(AdmitError::Write)?;
        Err(AdmitError::Rejected(code))
    }

    async fn connect<IO>(
        &self,
        tls: TlsStream<IO>,
        register: Register,
        peer: Option<IpAddr>,
        attested: Option<[u8; 32]>,
    ) -> Result<ConnectorId, AdmitError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let crypto = crate::admin::Tls::of(tls.get_ref().1);
        let (stream, kill) = Killable::new(tls);
        let grant = self.inner.config.limits.stream;
        let keep_alive = self.inner.config.keep_alive;
        let (sender, conn) = http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(keep_alive)
            .keep_alive_timeout(keep_alive)
            .keep_alive_while_idle(true)
            .max_header_list_size(grant.max_header_list_size)
            .initial_stream_window_size(grant.initial_stream_window)
            .initial_connection_window_size(grant.initial_connection_window)
            .handshake::<_, Full<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(AdmitError::Http)?;
        let id = register.connector_id;
        let task = tokio::spawn(async move {
            let _ended = conn.await;
        });
        let link = Link {
            sender,
            grant: grant.max_concurrent_streams,
            peer,
            kill,
            attested,
            tls: crypto,
        };
        let session = self.inner.registry.insert(register, link);
        let gateway = self.clone();
        tokio::spawn(async move { gateway.supervise(session, task).await });
        Ok(id)
    }

    /// Waits for the connection to end or its lease to expire; an expired
    /// lease drains it with `drain_grace`. Either way the session then
    /// leaves the registry.
    async fn supervise(&self, session: u64, mut task: JoinHandle<()>) {
        let lease = Duration::from_secs(u64::from(self.inner.config.lease_secs));
        tokio::select! {
            _ = &mut task => {}
            () = tokio::time::sleep(lease) => {
                self.inner.registry.mark_draining(|e| e.session == session);
                let _report = self.finish(&[session], self.inner.config.drain_grace).await;
                let _ended = task.await;
            }
        }
        self.remove(session);
    }
}

/// Admits `register` only if its SPIFFE ID is `proven`, the one in the
/// client certificate, an X.509-SVID the handshake verified.
fn checked(proven: Option<Result<String, String>>, register: Register) -> Outcome {
    match proven {
        Some(Ok(id)) if id == register.spiffe_id => Outcome::Admit(register),
        Some(Ok(id)) => Outcome::Refuse(
            RejectCode::IdentityMismatch,
            format!("the certificate is {id}, not {}", register.spiffe_id),
        ),
        Some(Err(e)) => Outcome::Refuse(RejectCode::IdentityMismatch, e),
        None => Outcome::Refuse(RejectCode::IdentityMismatch, "no client certificate".into()),
    }
}

/// `text` without control characters, cut to [`MAX_REASON_LEN`] bytes on
/// a character boundary, so it is always a valid `Reject` reason.
fn printable(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().map(|c| if c.is_control() { '?' } else { c }) {
        if out.len() + c.len_utf8() > MAX_REASON_LEN {
            break;
        }
        out.push(c);
    }
    out
}

/// Refuses a tool list (`tw/2`) that is not the one `tools_digest`
/// commits to: the names the gateway keeps must be the tools the
/// connector reported (ADR 0019).
fn tools_match(register: &Register) -> Result<(), (RejectCode, String)> {
    let Some(mcp) = register.mcp.as_ref().filter(|m| !m.tools.is_empty()) else {
        return Ok(());
    };
    let input = tunnelward_proto::tools_digest_input(&mcp.tools);
    let computed = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
    if computed.as_ref() == mcp.tools_digest {
        Ok(())
    } else {
        let reason = "mcp.tools does not match mcp.tools_digest".to_owned();
        Err((RejectCode::Invalid, reason))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_made_printable_and_short() {
        assert_eq!(printable("bad\u{1b}[2Jframe\n"), "bad?[2Jframe?");
        let long = "é".repeat(MAX_REASON_LEN);
        let cut = printable(&long);
        assert!(cut.len() <= MAX_REASON_LEN && cut.chars().all(|c| c == 'é'));
    }
}
