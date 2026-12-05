// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `tunnelward gateway --config <file>`: runs a gateway from its file.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tunnelward_gateway::Gateway;

use crate::config;
use crate::serve::{Listeners, bind, until_stopped};

/// Binds every listener, then serves until one fails or a stop is asked.
pub(crate) async fn run(path: &Path) -> Result<(), String> {
    let file = config::load(path)?;
    let mut checked = config::check(path, file).map_err(|problems| problems.join("\n"))?;
    let audit = open_sinks(&mut checked)?;
    // At once: a file renewed from here on is seen as a change.
    let watch = Watch {
        seen: stamps(&checked.watched),
        files: checked.watched,
        every: checked.reload_every,
    };
    let gateway = Gateway::new(checked.gateway);
    let listeners = listeners(&checked.listen, checked.admin).await?;
    println!("tunnelward gateway: {}", listeners.describe());
    let mut tasks = vec![tokio::spawn(reload(
        path.to_owned(),
        gateway.clone(),
        watch,
    ))];
    let every = checked.key_refresh;
    tasks.extend(
        checked
            .key_sets
            .into_iter()
            .map(|k| tokio::spawn(async move { k.keep_fresh(every).await })),
    );
    tasks.extend(
        checked
            .providers
            .map(|p| tokio::spawn(crate::providers::keep_fresh(p))),
    );
    tasks.extend(
        (checked.control)
            .map(|c| tokio::spawn(crate::control::pull::keep_pulling(c, gateway.clone()))),
    );
    let drain = Duration::from_secs(checked.listen.drain_secs.unwrap_or(30));
    let stopped = until_stopped(&gateway, listeners, drain).await;
    tasks.iter().for_each(tokio::task::JoinHandle::abort);
    // A last checkpoint signs everything written.
    if let Some(sink) = &audit {
        sink.close();
    }
    stopped
}

/// Opens the audit log and starts the span exporter the file asks for,
/// in `checked`'s gateway configuration; returns the log, to close.
fn open_sinks(
    checked: &mut config::Checked,
) -> Result<Option<Arc<tunnelward_audit::Sink>>, String> {
    let audit = (checked.audit.take())
        .map(crate::audit::Checked::open)
        .transpose()?;
    checked.gateway.audit.clone_from(&audit);
    let otlp = checked.otlp.take().map(crate::observe::Otlp::start);
    checked.gateway.ingress.otlp = otlp.transpose()?;
    Ok(audit)
}

/// Binds every listener `listen` names.
async fn listeners(
    listen: &config::Listen,
    admin: tunnelward_gateway::AdminConfig,
) -> Result<Listeners, String> {
    let admin = match listen.admin {
        Some(addr) => Some((bind(addr).await?, admin)),
        None => None,
    };
    Ok(Listeners {
        connectors: bind(listen.connectors).await?,
        ingress: bind(listen.ingress).await?,
        admin,
    })
}

/// The files to watch for renewal, when they were last seen, and how
/// often to look.
struct Watch {
    files: Vec<PathBuf>,
    seen: Vec<Option<SystemTime>>,
    every: Duration,
}

/// Each file's modification time, `None` where it cannot be read.
fn stamps(files: &[PathBuf]) -> Vec<Option<SystemTime>> {
    files
        .iter()
        .map(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
        .collect()
}

/// Swaps in the `[attestation]` rules and drains connections whose
/// statement is now revoked (ADR 0009).
async fn admission(gateway: Gateway, admission: Option<Arc<tunnelward_attest::Admission>>) {
    let drained = gateway.set_admission(admission).await;
    if drained.sessions > 0 {
        println!(
            "tunnelward gateway: drained {} connections admitted with a revoked attestation",
            drained.sessions
        );
    }
}

/// Every `every`, looks for changed files; when one changed, checks the
/// whole file again and swaps in its TLS configurations (G16). A file
/// that fails its checks leaves the running configuration in place.
async fn reload(path: PathBuf, gateway: Gateway, watch: Watch) {
    let Watch {
        mut files,
        mut seen,
        every,
    } = watch;
    loop {
        tokio::time::sleep(every).await;
        let now = stamps(&files);
        if now == seen {
            continue;
        }
        seen = now;
        match config::load(&path)
            .and_then(|file| config::check(&path, file).map_err(|p| p.join("; ")))
        {
            Ok(checked) => {
                gateway.set_tls(checked.gateway.tls.clone());
                gateway.set_ingress_tls(checked.gateway.ingress.tls.clone());
                // With [control] the policy comes from bundles, not the file.
                if checked.control.is_none() {
                    gateway.set_policy(checked.gateway.ingress.policy.clone());
                }
                tokio::spawn(admission(
                    gateway.clone(),
                    checked.gateway.attestation.clone(),
                ));
                seen = stamps(&checked.watched);
                files = checked.watched;
                println!("tunnelward gateway: certificates and policy reloaded");
            }
            Err(e) => {
                eprintln!(
                    "tunnelward gateway: not reloaded, keeping the running certificates: {e}"
                );
            }
        }
    }
}
