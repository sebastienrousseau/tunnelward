// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `tunnelward gateway --config <file>`: runs a gateway from its file.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::mpsc;
use tunnelward_audit::Sink;
use tunnelward_gateway::{AdminAction, AdminRequest, Gateway};

use crate::config;
use crate::serve::{Listeners, bind, until_stopped};
use crate::signal::Stop;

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
    let (actions, asked) = mpsc::channel(4);
    checked.admin.actions = Some(actions);
    let listeners = listeners(&checked.listen, checked.admin).await?;
    let stop = Stop::watch();
    say!("tunnelward gateway: {}", listeners.describe());
    let running = Running {
        path: path.to_owned(),
        gateway: gateway.clone(),
        audit: audit.clone(),
    };
    let mut tasks = vec![tokio::spawn(reload(running, watch, asked))];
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
    let stopped = until_stopped(&gateway, listeners, drain, stop).await;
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
        say!(
            "tunnelward gateway: drained {} connections admitted with a revoked attestation",
            drained.sessions
        );
    }
}

/// What the reload loop works on: the file, the gateway it configures,
/// and the audit log whose key it rotates.
struct Running {
    path: PathBuf,
    gateway: Gateway,
    audit: Option<Arc<Sink>>,
}

impl Running {
    /// Checks the whole file again and swaps in its TLS configurations
    /// (G16), policy and attestation rules; returns the files to watch.
    /// A file that fails its checks leaves the running configuration.
    fn apply(&self) -> Result<Vec<PathBuf>, String> {
        let checked = config::load(&self.path)
            .and_then(|file| config::check(&self.path, file).map_err(|p| p.join("; ")))?;
        let gateway = &self.gateway;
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
        say!("tunnelward gateway: certificates and policy reloaded");
        Ok(checked.watched)
    }

    /// The key `[audit] key` now names, from a file that passes its checks.
    fn audit_key(&self) -> Result<tunnelward_crypto::composite::SigningKey, String> {
        let mut checked = config::load(&self.path)
            .and_then(|file| config::check(&self.path, file).map_err(|p| p.join("; ")))?;
        let audit = checked.audit.take();
        Ok(audit
            .ok_or("the file no longer has an [audit] section")?
            .into_key())
    }

    /// Signs the audit log and receipts with the key in `[audit] key`
    /// from now on; returns its id.
    async fn rotate(&self) -> Result<String, String> {
        let sink = self
            .audit
            .clone()
            .ok_or("this gateway has no [audit] log")?;
        let key = self.audit_key()?;
        if key.public_key() == sink.public_key() {
            return Err("[audit] key holds the key in use: make a new one with \
                        `tunnelward audit keygen` and point key at it"
                .into());
        }
        let id = tokio::task::spawn_blocking(move || sink.rotate(key))
            .await
            .map_err(|e| e.to_string())??;
        say!("tunnelward gateway: audit key rotated to {id}");
        Ok(format!("key:{id}"))
    }
}

/// Takes `request`'s action and answers it; returns the files to watch
/// after a reload.
async fn act(running: &Running, request: AdminRequest) -> Option<Vec<PathBuf>> {
    let (result, watched) = match request.action {
        AdminAction::RotateKeys => (running.rotate().await, None),
        _ => match running.apply() {
            Ok(watched) => (Ok("reloaded".to_owned()), Some(watched)),
            Err(e) => (Err(e), None),
        },
    };
    let _answered = request.reply.send(result);
    watched
}

/// Every `every`, looks for changed files and reloads when one changed;
/// takes the admin API's reload and rotate requests as they come.
async fn reload(running: Running, watch: Watch, mut asked: mpsc::Receiver<AdminRequest>) {
    let Watch {
        mut files,
        mut seen,
        every,
    } = watch;
    loop {
        let watched = tokio::select! {
            () = tokio::time::sleep(every) => {
                let now = stamps(&files);
                if now == seen {
                    continue;
                }
                seen = now;
                running.apply().map_err(|e| say_err!(
                    "tunnelward gateway: not reloaded, keeping the running certificates: {e}"
                )).ok()
            }
            Some(request) = asked.recv() => act(&running, request).await,
        };
        if let Some(watched) = watched {
            seen = stamps(&watched);
            files = watched;
        }
    }
}
