// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Admin actions the gateway cannot take alone. Reloading the
//! configuration and rotating the audit key need the files, which belong
//! to whoever runs the gateway (the `tunnelward` binary, or an embedder):
//! the API hands each one over on [`AdminConfig::actions`] and answers
//! with what came back.

use std::net::IpAddr;
use std::time::Duration;

use http::StatusCode;
use tokio::sync::{mpsc, oneshot};

use super::{AdminConfig, Answer, json, text};
use crate::Gateway;

/// How long the API waits for the embedder's answer.
const TIMEOUT: Duration = Duration::from_secs(30);

/// What an operator asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminAction {
    /// `POST /policy/reload`: check the configuration again and swap in
    /// its policy, certificates and attestation rules.
    Reload,
    /// `POST /keys/rotate`: sign the audit log and receipts with the key
    /// now in the key file.
    RotateKeys,
}

impl AdminAction {
    /// The name the audit log records.
    fn name(self) -> &'static str {
        match self {
            Self::Reload => "reload",
            Self::RotateKeys => "rotate-keys",
        }
    }
}

/// One action to take, and where to say how it went: `Ok` with what was
/// done, or `Err` with why not.
#[derive(Debug)]
#[non_exhaustive]
pub struct AdminRequest {
    /// What was asked.
    pub action: AdminAction,
    /// Where the answer goes.
    pub reply: oneshot::Sender<Result<String, String>>,
}

/// The embedder's answer to `action`, or why there is none.
async fn ask(
    actions: Option<&mpsc::Sender<AdminRequest>>,
    action: AdminAction,
) -> Result<Result<String, String>, Answer> {
    let unavailable = || {
        text(
            StatusCode::NOT_IMPLEMENTED,
            "nothing handles this action here\n",
        )
    };
    let actions = actions.ok_or_else(unavailable)?;
    let (reply, answer) = oneshot::channel();
    actions
        .send(AdminRequest { action, reply })
        .await
        .map_err(|_| unavailable())?;
    match tokio::time::timeout(TIMEOUT, answer).await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(_)) => Err(unavailable()),
        Err(_) => Err(text(StatusCode::GATEWAY_TIMEOUT, "no answer in 30 s\n")),
    }
}

impl Gateway {
    /// Hands `action` to the embedder, audits it, and answers 200 with
    /// what was done, 409 with why not, or 501 when nothing handles it.
    pub(super) async fn action(
        &self,
        admin: &AdminConfig,
        action: AdminAction,
        peer: IpAddr,
    ) -> Answer {
        let result = match ask(admin.actions.as_ref(), action).await {
            Ok(result) => result,
            Err(answer) => return answer,
        };
        let detail = result.as_deref().unwrap_or_else(|e| e);
        self.audit_entry(action.name(), detail.to_owned(), result.is_ok(), peer);
        match &result {
            Ok(done) => json(&serde_json::json!({ "action": action.name(), "done": done })),
            Err(why) => {
                let mut answer =
                    json(&serde_json::json!({ "action": action.name(), "error": why }));
                *answer.status_mut() = StatusCode::CONFLICT;
                answer
            }
        }
    }
}
