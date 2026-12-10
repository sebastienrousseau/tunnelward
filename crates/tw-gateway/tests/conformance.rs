// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The conformance kit against Tunnelward's own gateway, which must pass
//! every check, and against a gateway that never answers, which must
//! fail the ones that need an answer.

mod common;

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tunnelward_conformance::{Report, Target, run};
use tunnelward_proto::{Accept, Frame, Limits, Reject, RejectCode, StreamLimits, encode};
use tunnelward_testpki as pki;

use common::{Res, gateway_config, start};

fn target(addr: &str) -> Res<Target> {
    Ok(Target::new(
        addr,
        pki::GATEWAY_NAME,
        &pki::roots(pki::CA)?,
        &pki::identity(pki::CONNECTOR),
        "spiffe://example.org/connector",
    )?
    .with_timeout(Duration::from_secs(2)))
}

fn failed(report: &Report) -> Vec<&str> {
    report
        .outcomes
        .iter()
        .filter(|o| !o.passed)
        .map(|o| o.check)
        .collect()
}

#[tokio::test]
async fn the_gateway_passes_every_check() -> Res<()> {
    let (gateway, addr) = start(gateway_config()?).await?;
    let report = run(&target(&addr)?).await;
    assert!(report.passed(), "{report}");
    let ids: Vec<&str> = report.outcomes.iter().map(|o| o.id).collect();
    let catalogue: Vec<&str> = tunnelward_conformance::CHECKS
        .iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(
        ids, catalogue,
        "every check runs, in catalogue order, under its id"
    );
    assert_eq!(
        gateway.routes(),
        ["conformance"],
        "the register check's route"
    );
    Ok(())
}

/// Speaks TLS with `tw/1`, then reads whatever comes and never answers.
async fn silent_gateway() -> Res<String> {
    let config = gateway_config()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&config.tls));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut sink = [0; 1024];
                    while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {}
                }
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn a_gateway_that_never_answers_fails_the_checks_that_need_an_answer() -> Res<()> {
    let addr = silent_gateway().await?;
    let report = run(&target(&addr)?).await;
    assert!(!report.passed());
    assert_eq!(
        failed(&report),
        ["malformed", "oversized", "version", "identity", "register"],
        "{report}"
    );
    Ok(())
}

/// What a scripted gateway does with each connection.
#[derive(Clone, Copy)]
struct Script {
    /// Serve a connection that did not offer `tw/1`.
    any_alpn: bool,
    /// The frame it answers the first bytes with; none, to close at once.
    answer: Option<fn() -> Frame>,
    /// After answering, hang up instead of holding the connection.
    close: bool,
}

fn accept() -> Frame {
    Frame::Accept(Accept {
        lease_secs: 30,
        limits: StreamLimits::default(),
    })
}

fn wrong_reject() -> Frame {
    Frame::Reject(Reject {
        code: RejectCode::RouteOwned,
        reason: "always this".into(),
    })
}

/// A gateway that follows `script`, whatever it is sent.
async fn scripted_gateway(script: Script) -> Res<String> {
    let mut tls = (*gateway_config()?.tls).clone();
    if script.any_alpn {
        tls.alpn_protocols.clear();
    }
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(follow(script, acceptor.clone(), tcp));
        }
    });
    Ok(addr)
}

/// Follows `script` on one connection.
async fn follow(script: Script, acceptor: TlsAcceptor, tcp: tokio::net::TcpStream) {
    let Ok(mut tls) = acceptor.accept(tcp).await else {
        return;
    };
    let mut sink = [0; 1024];
    if !matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {
        return;
    }
    let Some(answer) = script.answer else { return };
    let bytes = encode(&answer(), &Limits::default()).unwrap_or_default();
    if tls.write_all(&bytes).await.is_err() || script.close {
        return;
    }
    while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {}
}

/// Each failing check's id and the start of its detail.
fn failures(report: &Report) -> Vec<(&str, String)> {
    let first_words = |d: &str| d.split(['(', ':']).next().unwrap_or("").trim().to_owned();
    let failed = report.outcomes.iter().filter(|o| !o.passed);
    failed.map(|o| (o.check, first_words(&o.detail))).collect()
}

#[tokio::test]
async fn a_gateway_that_accepts_everything_fails_every_check() -> Res<()> {
    let script = Script {
        any_alpn: true,
        answer: Some(accept),
        close: false,
    };
    let report = run(&target(&scripted_gateway(script).await?)?).await;
    let accepted = "answered Accept".to_owned();
    assert_eq!(
        failures(&report),
        [
            ("alpn", "accepted a registration without tw/1".to_owned()),
            ("malformed", accepted.clone()),
            ("oversized", accepted.clone()),
            ("version", accepted.clone()),
            ("identity", accepted),
            (
                "register",
                "Accept, then no HTTP/2 preface within the timeout".to_owned()
            ),
        ],
        "{report}"
    );
    Ok(())
}

#[tokio::test]
async fn a_gateway_that_refuses_with_the_wrong_code_fails_on_the_code() -> Res<()> {
    let script = Script {
        any_alpn: false,
        answer: Some(wrong_reject),
        close: true,
    };
    let report = run(&target(&scripted_gateway(script).await?)?).await;
    let wrong = "Reject RouteOwned, not".to_owned();
    let fails = failures(&report);
    assert_eq!(
        fails,
        [
            ("malformed", format!("{wrong} Malformed")),
            ("version", format!("{wrong} UnsupportedVersion")),
            ("identity", format!("{wrong} IdentityMismatch")),
            ("register", "answered Reject".to_owned()),
        ],
        "{report}"
    );
    Ok(())
}

#[tokio::test]
async fn a_gateway_that_hangs_up_passes_only_where_hanging_up_is_right() -> Res<()> {
    let script = Script {
        any_alpn: true,
        answer: None,
        close: true,
    };
    let report = run(&target(&scripted_gateway(script).await?)?).await;
    let closed = "closed without a Reject".to_owned();
    assert_eq!(
        failures(&report),
        [
            ("malformed", closed.clone()),
            ("version", closed.clone()),
            ("identity", closed),
            ("register", "closed".to_owned()),
        ],
        "{report}"
    );
    let passed: Vec<&str> = report
        .outcomes
        .iter()
        .filter(|o| o.passed)
        .map(|o| o.check)
        .collect();
    assert_eq!(passed, ["alpn", "oversized"], "{report}");
    Ok(())
}

#[tokio::test]
async fn a_gateway_that_accepts_then_hangs_up_has_no_http2() -> Res<()> {
    let script = Script {
        any_alpn: false,
        answer: Some(accept),
        close: true,
    };
    let report = run(&target(&scripted_gateway(script).await?)?).await;
    let register = report.outcomes.iter().find(|o| o.check == "register");
    assert!(register.is_some_and(|o| !o.passed), "{report}");
    let detail = register.map(|o| o.detail.as_str()).unwrap_or_default();
    assert!(detail.starts_with("Accept, then no HTTP/2: "), "{report}");
    Ok(())
}

#[tokio::test]
async fn a_target_prints_its_address_and_names_a_bad_server_name() -> Res<()> {
    let target = target("127.0.0.1:1")?.with_route("payments");
    let shown = format!("{target:?}");
    assert!(shown.starts_with("Target { addr: \"127.0.0.1:1\", spiffe_id: \"spiffe://example.org/connector\", route: \"payments\""), "{shown}");
    assert!(shown.ends_with(", .. }"), "{shown}");
    let bad = Target::new(
        "127.0.0.1:1",
        "not a name!",
        &pki::roots(pki::CA)?,
        &pki::identity(pki::CONNECTOR),
        "spiffe://example.org/connector",
    )
    .err()
    .unwrap_or_default();
    assert!(bad.starts_with("server name \"not a name!\": "), "{bad}");
    Ok(())
}
