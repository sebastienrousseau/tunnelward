// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Describing the stdio server (ADR 0017) on processes of the bridge's
//! own, never one serving a client.

use serde_json::Value;

use super::StdioBridge;
use super::session::Session;

impl StdioBridge {
    /// Starts the server once, asks who it is and what tools it has,
    /// and ends it (ADR 0017).
    ///
    /// # Errors
    ///
    /// The step that failed.
    pub async fn describe(&self) -> Result<crate::Described, String> {
        // `server/discover` on a process of its own: a server of an
        // earlier revision then meets the earlier exchange on a fresh
        // one, never an unknown method before `initialize`.
        let session = Session::start(&self.config)?;
        let mut ask = Asking {
            bridge: self,
            session: &session,
        };
        if let Some((name, version)) = crate::describe::discovered(&mut ask).await {
            let tools = crate::describe::tools(&mut ask, true).await;
            session.end();
            return crate::Described::new(&name, &version, &tools?);
        }
        session.end();
        let session = Session::start(&self.config)?;
        let described = self.describe_on(&session).await;
        session.end();
        described
    }

    async fn describe_on(&self, session: &Session) -> Result<crate::Described, String> {
        let mut ask = Asking {
            bridge: self,
            session,
        };
        let init = crate::describe::Ask::ask(&mut ask, crate::describe::initialize()).await?;
        let (name, version) = crate::tools::server_info(&init);
        let (name, version) = (name.to_owned(), version.to_owned());
        session.send(&crate::describe::initialized()).await?;
        let tools = crate::describe::tools(&mut ask, false).await?;
        crate::Described::new(&name, &version, &tools)
    }
}

/// One describing session on the bridge's own process.
struct Asking<'a> {
    bridge: &'a StdioBridge,
    session: &'a Session,
}

impl crate::describe::Ask for Asking<'_> {
    async fn ask(&mut self, request: Value) -> Result<Value, String> {
        let found = (self
            .bridge
            .exchange(self.session, std::slice::from_ref(&request))
            .await)
            .map_err(|(_, why)| why)?;
        crate::describe::result_of(&found, &request["id"])
    }
}
